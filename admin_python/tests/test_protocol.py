import base64
import json
import socket
import time
from pathlib import Path

from blockchain import Blockchain
from contract_engine import ContractEngine
from crypto_utils import (
    compute_message_hmac,
    decrypt_paper_bytes,
    derive_session_key,
    encrypt_paper_bytes,
    generate_nonce_hex,
    sha256_bytes,
    unwrap_key_from_session,
    verify_message_hmac,
)
from profiles import ExamSession, ProfileStore, STATUS_LOCKED_OUT, STATUS_PAPER_RECEIVED, STATUS_TAMPERED, StudentProfile
from server import AdminTCPServer, now_ms


class MockStudentClient:
    """Test helper implementing the exact student TCP JSON-lines protocol."""

    def __init__(self, host: str, port: int, student_id: str, pin: str) -> None:
        self.student_id = student_id
        self.pin = pin
        self.sock = socket.create_connection((host, port), timeout=5.0)
        self.reader = self.sock.makefile("r", encoding="utf-8")
        self.session_key: bytes | None = None
        self.offset_ms = 0

    def send(self, msg_type: str, payload: dict | None = None, exam_id: str = "", sign: bool = True, nonce: str | None = None, ts: int | None = None):
        payload = payload or {}
        n = nonce or generate_nonce_hex(16)
        t = ts if ts is not None else (now_ms() + self.offset_ms)
        sig = ""
        if sign:
            assert self.session_key is not None
            sig = compute_message_hmac(self.session_key, msg_type, self.student_id, exam_id, n, t, payload)
        env = {
            "type": msg_type,
            "student_id": self.student_id,
            "exam_id": exam_id,
            "nonce": n,
            "timestamp": t,
            "payload": payload,
            "hmac": sig,
        }
        self.sock.sendall((json.dumps(env, separators=(",", ":")) + "\n").encode("utf-8"))
        return env

    def recv(self) -> dict:
        line = self.reader.readline()
        assert line, "Connection closed unexpectedly"
        msg = json.loads(line)
        if self.session_key is not None and msg["type"] not in {"CHALLENGE", "ERROR"}:
            assert verify_message_hmac(self.session_key, msg) is True
        return msg

    def authenticate(self) -> dict:
        self.send("HELLO", {}, sign=False)
        ch = self.recv()
        assert ch["type"] == "CHALLENGE"
        challenge_hex = ch["payload"]["challenge"]
        iters = ch["payload"]["kdf_iterations"]
        self.offset_ms = int(ch["payload"]["server_time_ms"]) - now_ms()
        self.session_key = derive_session_key(self.pin, self.student_id, challenge_hex, iterations=iters)
        self.send("AUTH", {"challenge": challenge_hex}, sign=True)
        auth_ok = self.recv()
        assert auth_ok["type"] == "AUTH_OK"
        return auth_ok

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


def _start_test_server(tmp_path: Path, unlock_offset_ms: int = 60_000):
    bc = Blockchain(tmp_path / "chain.json", difficulty=2)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.add_profile(StudentProfile("STU1", "Alice", "CTR-1", "123456", allowed=True))
    profiles.add_profile(StudentProfile("STU2", "Bob", "CTR-1", "654321", allowed=True))
    engine = ContractEngine(bc, profiles)

    plaintext = b"%PDF-1.4 Test Paper Content " * 3000  # > 64 KB to exercise multi-chunk transfer
    enc = encrypt_paper_bytes(plaintext)
    pkg_path = tmp_path / "exam.enc"
    pkg_path.write_bytes(enc["package"])

    exam = ExamSession(
        exam_id="EXAM-2026",
        unlock_timestamp_ms=now_ms() + unlock_offset_ms,
        duration_minutes=60,
        authorized_student_ids=["STU1", "STU2"],
        authorized_center_ids=["CTR-1"],
        file_sha256=enc["file_sha256"],
        ciphertext_sha256=enc["ciphertext_sha256"],
        package_sha256=enc["package_sha256"],
        package_path=str(pkg_path),
        package_size=len(enc["package"]),
        exam_key=enc["key"],
    )

    server = AdminTCPServer(
        host="127.0.0.1",
        port=0,
        blockchain=bc,
        profiles=profiles,
        contract_engine=engine,
        kdf_iterations=5_000,
    )
    port = server.start()
    server.set_exam(exam)
    return server, port, bc, profiles, exam, plaintext


def test_full_protocol_multi_client_distribution_and_unlock(tmp_path: Path):
    server, port, bc, profiles, exam, plaintext = _start_test_server(tmp_path, unlock_offset_ms=30_000)
    c1 = MockStudentClient("127.0.0.1", port, "STU1", "123456")
    c2 = MockStudentClient("127.0.0.1", port, "STU2", "654321")
    try:
        c1.authenticate()
        c2.authenticate()

        c1.send("PRECHECK_STATUS", {"passed": True, "issues": []}, exam_id=exam.exam_id)
        c2.send("PRECHECK_STATUS", {"passed": True, "issues": []}, exam_id=exam.exam_id)
        time.sleep(0.15)

        # Distribute encrypted package (> 64 KB -> 2 chunks)
        delivery = server.distribute_package()
        assert delivery["STU1"] == "Delivered"
        assert delivery["STU2"] == "Delivered"

        # Reassemble chunks on c1
        meta = c1.recv()
        assert meta["type"] == "PACKAGE_META"
        chunks = []
        for _ in range(meta["payload"]["total_chunks"]):
            part = c1.recv()
            assert part["type"] == "PACKAGE_DATA"
            chunks.append(base64.b64decode(part["payload"]["data_b64"]))
        pkg_bytes = b"".join(chunks)
        assert len(pkg_bytes) == meta["payload"]["package_size"]

        # Early key request must be denied and recorded on chain
        c1.send("KEY_REQUEST", {}, exam_id=exam.exam_id)
        early_resp = c1.recv()
        assert early_resp["type"] == "KEY_RESPONSE"
        assert early_resp["payload"]["allowed"] is False
        assert early_resp["payload"]["event_type"] == "EARLY_REQUEST_BLOCKED"

        # Advance unlock time into the past and re-request key
        exam.unlock_timestamp_ms = now_ms() - 1_000
        c1.send("KEY_REQUEST", {}, exam_id=exam.exam_id)
        ok_resp = c1.recv()
        assert ok_resp["type"] == "KEY_RESPONSE"
        assert ok_resp["payload"]["allowed"] is True
        unwrapped_key = unwrap_key_from_session(ok_resp["payload"]["wrapped_key"], c1.session_key)
        assert decrypt_paper_bytes(pkg_bytes, unwrapped_key) == plaintext

        assert profiles.get_live_state("STU1").status == STATUS_PAPER_RECEIVED
        c1.send("PAPER_OPENED", {}, exam_id=exam.exam_id)
        time.sleep(0.1)
        assert profiles.get_live_state("STU1").status == "Unlocked"
        ok_chain, _ = bc.verify_chain()
        assert ok_chain is True
    finally:
        c1.close()
        c2.close()
        server.stop()


def test_protocol_rejects_replay_clock_skew_and_wrong_pin(tmp_path: Path):
    server, port, bc, profiles, exam, _ = _start_test_server(tmp_path, unlock_offset_ms=-1_000)
    bad = MockStudentClient("127.0.0.1", port, "STU1", "000000")
    good = MockStudentClient("127.0.0.1", port, "STU1", "123456")
    try:
        # Wrong PIN fails AUTH
        bad.send("HELLO", {}, sign=False)
        ch = bad.recv()
        bad.session_key = derive_session_key("000000", "STU1", ch["payload"]["challenge"], iterations=ch["payload"]["kdf_iterations"])
        bad.send("AUTH", {"challenge": ch["payload"]["challenge"]}, sign=True)
        err = bad.recv()
        assert err["type"] == "ERROR"
        assert err["payload"]["code"] == "AUTH_FAILED"

        # Good client authenticates
        good.authenticate()

        # Replayed nonce rejected
        fixed_nonce = generate_nonce_hex(16)
        good.send("TIME_SYNC", {}, exam_id=exam.exam_id, nonce=fixed_nonce)
        assert good.recv()["type"] == "TIME_SYNC"
        good.send("TIME_SYNC", {}, exam_id=exam.exam_id, nonce=fixed_nonce)
        rep_err = good.recv()
        assert rep_err["type"] == "ERROR"
        assert rep_err["payload"]["code"] == "SECURITY_REJECTED"

        # Clock skew > 30s rejected
        good.send("TIME_SYNC", {}, exam_id=exam.exam_id, ts=now_ms() - 45_000)
        skew_err = good.recv()
        assert skew_err["type"] == "ERROR"
        assert skew_err["payload"]["code"] == "SECURITY_REJECTED"
    finally:
        bad.close()
        good.close()
        server.stop()


def test_protocol_wrong_key_lockout_and_tamper_destroy(tmp_path: Path):
    server, port, bc, profiles, exam, _ = _start_test_server(tmp_path, unlock_offset_ms=-1_000)
    c1 = MockStudentClient("127.0.0.1", port, "STU1", "123456")
    c2 = MockStudentClient("127.0.0.1", port, "STU2", "654321")
    try:
        c1.authenticate()
        for _ in range(3):
            c1.send("WRONG_KEY", {"reason": "AEADBadTagException"}, exam_id=exam.exam_id)
        destroy_msg = c1.recv()
        assert destroy_msg["type"] == "DESTROY"
        assert profiles.get_live_state("STU1").status == STATUS_LOCKED_OUT

        c2.authenticate()
        c2.send("TAMPER", {"reason": "Package checksum mismatch"}, exam_id=exam.exam_id)
        d2 = c2.recv()
        assert d2["type"] == "DESTROY"
        assert profiles.get_live_state("STU2").status == STATUS_TAMPERED
    finally:
        c1.close()
        c2.close()
        server.stop()


def test_violation_message_hmac_validation(tmp_path: Path):
        server, port, bc, profiles, _, _ = _start_test_server(tmp_path)
        client = MockStudentClient("127.0.0.1", port, "STU1", "123456")
        client.authenticate()
        evidence = b"jpeg-evidence-frame"
        payload = {
            "type": "PHONE_DETECTED",
            "student_id": "STU1",
            "node_id": "CTR-01",
            "exam_id": "EXAM-2026",
            "confidence": 0.95,
            "evidence_sha256": sha256_bytes(evidence),
            "evidence_b64": base64.b64encode(evidence).decode("ascii"),
            "ts": now_ms(),
        }
        client.send("VIOLATION", payload, sign=False)
        error = client.recv()
        assert error["type"] == "ERROR"
        assert error["payload"]["code"] == "SECURITY_REJECTED"

        client.send("VIOLATION", payload, sign=True)
        time.sleep(0.2)
        assert profiles.get_live_state("STU1").status == "TERMINATED - PHONE"
        evidence_files = list((tmp_path / "evidence").glob("*.jpg"))
        assert len(evidence_files) == 1
        assert evidence_files[0].read_bytes() == evidence
        client.close()
        server.stop()


def test_phone_violation_only_terminates_the_triggering_student(tmp_path: Path):
        server, port, bc, profiles, exam, _ = _start_test_server(tmp_path)
        client1 = MockStudentClient("127.0.0.1", port, "STU1", "123456")
        client2 = MockStudentClient("127.0.0.1", port, "STU2", "654321")
        client1.authenticate()
        client2.authenticate()

        client1.send(
            "VIOLATION",
            {
                "type": "PHONE_DETECTED",
                "student_id": "STU1",
                "node_id": "CTR-01",
                "exam_id": exam.exam_id,
                "confidence": 0.95,
                "evidence_sha256": "d" * 64,
                "ts": now_ms(),
            },
            exam_id=exam.exam_id,
        )
        time.sleep(0.2)

        assert profiles.get_live_state("STU1").status == "TERMINATED - PHONE"
        assert profiles.get_live_state("STU2").status == "EXAM CLOSED - PHONE"
        destroy = client2.recv()
        assert destroy["type"] == "DESTROY"
        assert destroy["payload"]["triggering_student_id"] == "STU1"
        assert "GLOBAL_PHONE_TERMINATION" in [block.event_type for block in bc.get_blocks()]
        client1.close()
        client2.close()
        server.stop()


def test_normal_exam_completion_is_not_logged_as_timeout(tmp_path: Path):
        server, port, bc, profiles, _, _ = _start_test_server(tmp_path)
        client = MockStudentClient("127.0.0.1", port, "STU1", "123456")
        client.authenticate()
        client.send("EXAM_END", {"reason": "EXAM_COMPLETED"})
        time.sleep(0.2)

        assert profiles.get_live_state("STU1").status == "Completed"
        assert bc.get_blocks()[-1].event_type == "EXAM_COMPLETED"
        assert "EXAM_TIMEOUT" not in [block.event_type for block in bc.get_blocks()]
        client.close()
        time.sleep(0.2)
        assert profiles.get_live_state("STU1").status == "Completed"
        server.stop()


def test_send_encrypted_key_stages_before_unlock_and_releases_after(tmp_path: Path):
    server, port, bc, profiles, exam, plaintext = _start_test_server(tmp_path, unlock_offset_ms=30_000)
    c1 = MockStudentClient("127.0.0.1", port, "STU1", "123456")
    try:
        c1.authenticate()
        c1.send("PRECHECK_STATUS", {"passed": True, "issues": []}, exam_id=exam.exam_id)
        time.sleep(0.1)

        # Before unlock time: staged locked preview only (never raw key)
        res_early = server.send_encrypted_key_to_students(["STU1"])
        assert "Staged" in res_early["STU1"]
        staged_msg = c1.recv()
        assert staged_msg["type"] == "KEY_RESPONSE"
        assert staged_msg["payload"]["allowed"] is False
        assert staged_msg["payload"]["staged_locked"] is True
        assert "wrapped_key" not in staged_msg["payload"]

        # After unlock time: releases AES-GCM wrapped key
        exam.unlock_timestamp_ms = now_ms() - 1_000
        res_open = server.send_encrypted_key_to_students(["STU1"])
        assert "Released" in res_open["STU1"]
        ok_msg = c1.recv()
        assert ok_msg["type"] == "KEY_RESPONSE"
        assert ok_msg["payload"]["allowed"] is True
        unwrapped = unwrap_key_from_session(ok_msg["payload"]["wrapped_key"], c1.session_key)
        assert unwrapped == exam.exam_key
    finally:
        c1.close()
        server.stop()
