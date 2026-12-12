"""
End-to-End Demo Script for Question Paper Leakage Prevention Using Blockchain.

Default behavior (per project spec):
  - Generates a valid sample PDF exam paper
  - Sets unlock time 2 minutes (120 seconds) ahead for 1 student (STU001)
  - Starts the Admin TCP server + local blockchain
  - Connects a student client over TCP (challenge-response PBKDF2 + HMAC)
  - Sends encrypted package BEFORE unlock time (key withheld)
  - Verifies an early KEY_REQUEST is blocked and recorded on the blockchain
  - Waits until unlock time, requests key, unwraps & decrypts in memory, verifies SHA-256
  - Verifies the full blockchain integrity at completion

Options:
  python docs/demo_e2e.py                   # Real 2-minute (120s) countdown end-to-end demo
  python docs/demo_e2e.py --unlock-seconds 4  # Fast verification mode
  python docs/demo_e2e.py --server-only       # Run Admin server +2m for interactive Java Student GUI demo
"""

from __future__ import annotations

import argparse
import base64
import json
import shutil
import socket
import sys
import time
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
ADMIN_DIR = ROOT_DIR / "admin_python"
if str(ADMIN_DIR) not in sys.path:
    sys.path.insert(0, str(ADMIN_DIR))

from blockchain import Blockchain
from contract_engine import ContractEngine
from crypto_utils import (
    compute_message_hmac,
    decrypt_paper_bytes,
    derive_session_key,
    encode_grouped_base32,
    encrypt_paper_bytes,
    generate_nonce_hex,
    secure_delete_file,
    sha256_bytes,
    unwrap_key_from_session,
    verify_message_hmac,
)
from profiles import ExamSession, ProfileStore, StudentProfile
from nodes import ALERT, NodeRegistry
from server import AdminTCPServer, now_ms


def build_minimal_pdf(title: str, lines: list[str]) -> bytes:
    """Create a valid single-page PDF document purely in Python."""
    def pdf_escape(text: str) -> str:
        ascii_safe = text.encode("latin-1", "replace").decode("latin-1")
        return ascii_safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    stream_ops = ["BT", "/F1 16 Tf", "50 750 Td", f"({pdf_escape(title)}) Tj", "/F1 12 Tf"]
    for idx, line in enumerate(lines):
        y_step = -26 if idx == 0 else -20
        stream_ops.append(f"0 {y_step} Td ({pdf_escape(line)}) Tj")
    stream_ops.append("ET")
    stream_bytes = "\n".join(stream_ops).encode("latin-1")

    objects = [
        b"1 0 obj << /Type /Catalog /Pages 2 0 R >> endobj\n",
        b"2 0 obj << /Type /Pages /Kids [3 0 R] /Count 1 >> endobj\n",
        b"3 0 obj << /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >> endobj\n",
        b"4 0 obj << /Type /Font /Subtype /Type1 /BaseFont /Helvetica >> endobj\n",
        f"5 0 obj << /Length {len(stream_bytes)} >> stream\n".encode("ascii")
        + stream_bytes
        + b"\nendstream endobj\n",
    ]

    pdf = bytearray(b"%PDF-1.4\n")
    offsets = [0]
    for obj in objects:
        offsets.append(len(pdf))
        pdf.extend(obj)
    xref_pos = len(pdf)
    pdf.extend(f"xref\n0 {len(offsets)}\n0000000000 65535 f \n".encode("ascii"))
    for off in offsets[1:]:
        pdf.extend(f"{off:010d} 00000 n \n".encode("ascii"))
    pdf.extend(
        f"trailer << /Size {len(offsets)} /Root 1 0 R >>\nstartxref\n{xref_pos}\n%%EOF\n".encode("ascii")
    )
    return bytes(pdf)


def run_demo(unlock_seconds: int, port: int, server_only: bool) -> int:
    demo_dir = ROOT_DIR / "docs" / "demo_run_data"
    if demo_dir.exists():
        shutil.rmtree(demo_dir)
    demo_dir.mkdir(parents=True, exist_ok=True)

    print("=== Question Paper Leakage Prevention — End-to-End Demo ===")
    pdf_path = demo_dir / "sample_exam_plaintext.pdf"
    pdf_bytes = build_minimal_pdf(
        "CS-401 DISTRIBUTED SYSTEMS - CONFIDENTIAL EXAM",
        [
            "Student Instructions: Answer all 3 questions.",
            "Q1. Explain how AES-256-GCM provides both confidentiality and integrity.",
            "Q2. Why does proof-of-work hash chaining detect post-hoc log tampering?",
            "Q3. Describe challenge-response session authentication without sending PINs.",
        ],
    )
    pdf_path.write_bytes(pdf_bytes)

    enc = encrypt_paper_bytes(pdf_bytes)
    pkg_path = demo_dir / "CS401.enc"
    pkg_path.write_bytes(enc["package"])
    secure_delete_file(pdf_path)

    key_b32 = encode_grouped_base32(enc["key"])
    print(f"[1] Paper encrypted (AES-256-GCM) and original plaintext securely deleted.")
    print(f"    Original SHA-256:   {enc['file_sha256']}")
    print(f"    Ciphertext SHA-256: {enc['ciphertext_sha256']}")
    print(f"    Exam Key (Admin):   {key_b32}")

    bc = Blockchain(demo_dir / "chain.json", difficulty=3)
    profiles = ProfileStore(demo_dir / "profiles.json")
    profiles.add_profile(StudentProfile("STU001", "Demo Student", "CTR-01", "123456", allowed=True))
    engine = ContractEngine(bc, profiles)

    unlock_ms = now_ms() + (unlock_seconds * 1000)
    exam = ExamSession(
        exam_id="CS401",
        unlock_timestamp_ms=unlock_ms,
        duration_minutes=60,
        authorized_student_ids=["STU001"],
        authorized_center_ids=["CTR-01"],
        file_sha256=enc["file_sha256"],
        ciphertext_sha256=enc["ciphertext_sha256"],
        package_sha256=enc["package_sha256"],
        package_path=str(pkg_path),
        package_size=len(enc["package"]),
        exam_key=enc["key"],
    )
    bc.add_event(
        "PAPER_ENCRYPTED",
        {
            "exam_id": exam.exam_id,
            "file_sha256": exam.file_sha256,
            "ciphertext_sha256": exam.ciphertext_sha256,
            "unlock_timestamp_ms": unlock_ms,
            "authorized_center_ids": ["CTR-01"],
            "authorized_student_ids": ["STU001"],
        },
    )

    server = AdminTCPServer("127.0.0.1" if not server_only else "0.0.0.0", port, bc, profiles, engine)
    bound_port = server.start()
    server.set_exam(exam)
    print(f"[2] Admin TCP server listening on port {bound_port}. Unlock scheduled in {unlock_seconds}s.")

    if server_only:
        print("[*] Running in --server-only mode for Java Student GUI.")
        print("    Student ID: STU001   |   PIN: 123456   |   Center: CTR-01")
        print("    Distributing automatically once STU001 passes pre-check...")
        try:
            distributed = False
            while True:
                live = profiles.get_live_state("STU001")
                if not distributed and live.precheck_passed:
                    res = server.distribute_package(["STU001"])
                    print(f"    Distribution result: {res}")
                    distributed = True
                time.sleep(1)
        except KeyboardInterrupt:
            server.stop()


class LocalDemoStudent:
    def __init__(self, port: int, student_id: str, node_id: str, pin: str) -> None:
            self.port = port
            self.student_id = student_id
            self.node_id = node_id
            self.pin = pin
            self.session_key: bytes | None = None
            self.exam_id = ""
            self.offset_ms = 0
            self.sock = socket.create_connection(("127.0.0.1", port), timeout=5)
            self.reader = self.sock.makefile("r", encoding="utf-8")

    def send(self, msg_type: str, payload: dict, sign: bool = True) -> None:
            ts = now_ms() + self.offset_ms
            nonce = generate_nonce_hex(16)
            hmac = ""
            if sign:
                assert self.session_key is not None
                hmac = compute_message_hmac(
                    self.session_key,
                    msg_type,
                    self.student_id,
                    self.exam_id,
                    nonce,
                    ts,
                    payload,
                )
            envelope = {
                "type": msg_type,
                "student_id": self.student_id,
                "exam_id": self.exam_id,
                "nonce": nonce,
                "timestamp": ts,
                "payload": payload,
                "hmac": hmac,
            }
            self.sock.sendall((json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8"))

    def recv(self) -> dict:
            msg = json.loads(self.reader.readline())
            if self.session_key is not None and msg["type"] not in {"CHALLENGE", "ERROR"}:
                assert verify_message_hmac(self.session_key, msg)
            return msg

    def authenticate(self) -> None:
            self.send("HELLO", {"node_id": self.node_id}, sign=False)
            challenge = self.recv()
            payload = challenge["payload"]
            self.offset_ms = int(payload["server_time_ms"]) - now_ms()
            self.session_key = derive_session_key(
                self.pin,
                self.student_id,
                payload["challenge"],
                iterations=int(payload["kdf_iterations"]),
            )
            self.send(
                "AUTH",
                {"challenge": payload["challenge"], "node_id": self.node_id, "crash_leftover": False},
            )
            auth = self.recv()
            assert auth["type"] == "AUTH_OK"
            self.exam_id = auth["payload"]["exam"]["exam_id"]
            self.send("PRECHECK_STATUS", {"passed": True, "issues": []})

    def close(self) -> None:
            self.sock.close()


def run_local_demo() -> int:
    demo_dir = ROOT_DIR / "docs" / "demo_run_data"
    if demo_dir.exists():
            shutil.rmtree(demo_dir)
    demo_dir.mkdir(parents=True)
    pdf_bytes = build_minimal_pdf("LOCAL DEMO", ["Single-laptop exam center demo"])
    enc = encrypt_paper_bytes(pdf_bytes)
    pkg_path = demo_dir / "local.enc"
    pkg_path.write_bytes(enc["package"])

    bc = Blockchain(demo_dir / "chain.json", difficulty=2)
    profiles = ProfileStore(demo_dir / "profiles.json")
    profiles.add_profile(StudentProfile("STU001", "Demo One", "CTR-01", "123456"))
    profiles.add_profile(StudentProfile("STU002", "Demo Two", "CTR-02", "123456"))
    nodes = NodeRegistry(demo_dir / "nodes.json", bc, profiles)
    engine = ContractEngine(bc, profiles)
    unlock_ms = now_ms() + 30_000
    exam = ExamSession(
            exam_id="LOCAL-DEMO",
            unlock_timestamp_ms=unlock_ms,
            duration_minutes=60,
            authorized_student_ids=["STU001", "STU002"],
            authorized_center_ids=["CTR-01", "CTR-02"],
            file_sha256=enc["file_sha256"],
            ciphertext_sha256=enc["ciphertext_sha256"],
            package_sha256=enc["package_sha256"],
            package_path=str(pkg_path),
            package_size=len(enc["package"]),
            exam_key=enc["key"],
    )
    server = AdminTCPServer(
            "127.0.0.1",
            0,
            bc,
            profiles,
            engine,
            node_registry=nodes,
    )
    port = server.start()
    server.set_exam(exam)
    server.simulate_dummy_nodes()
    students = [
            LocalDemoStudent(port, "STU001", "CTR-01", "123456"),
            LocalDemoStudent(port, "STU002", "CTR-02", "123456"),
    ]
    try:
            for student in students:
                student.authenticate()
            print("[local-demo] Waiting 30 seconds for unlock...")
            while now_ms() < unlock_ms:
                time.sleep(0.2)
            for student in students:
                student.send("KEY_REQUEST", {})
                response = student.recv()
                assert response["payload"]["allowed"] is True
            students[1].send(
                "VIOLATION",
                {
                    "type": "PHONE_DETECTED",
                    "student_id": "STU002",
                    "node_id": "CTR-02",
                    "exam_id": exam.exam_id,
                    "confidence": 0.95,
                    "evidence_sha256": "d" * 64,
                    "ts": now_ms(),
                },
            )
            time.sleep(0.3)
            assert profiles.get_live_state("STU002").status == "TERMINATED - PHONE"
            assert nodes.snapshot()[1].status == ALERT
            assert profiles.get_live_state("STU001").status != "TERMINATED - PHONE"
            event_types = [block.event_type for block in bc.get_blocks()]
            assert {"PHONE_DETECTED", "EXAM_AUTO_SUBMITTED"} <= set(event_types)
            ok, _ = bc.verify_chain()
            assert ok
            print("[local-demo] Assertions passed.")
            return 0
    finally:
            for student in students:
                student.close()
            server.stop()
            return 0

    sock = socket.create_connection(("127.0.0.1", bound_port), timeout=5.0)
    reader = sock.makefile("r", encoding="utf-8")
    offset_ms = 0
    session_key: bytes | None = None

    def send(msg_type: str, payload: dict, sign: bool = True):
        t = now_ms() + offset_ms
        n = generate_nonce_hex(16)
        sig = compute_message_hmac(session_key, msg_type, "STU001", exam.exam_id, n, t, payload) if sign else ""
        env = {
            "type": msg_type,
            "student_id": "STU001",
            "exam_id": exam.exam_id,
            "nonce": n,
            "timestamp": t,
            "payload": payload,
            "hmac": sig,
        }
        sock.sendall((json.dumps(env, separators=(",", ":")) + "\n").encode("utf-8"))

    def recv() -> dict:
        line = reader.readline()
        msg = json.loads(line)
        if session_key is not None and msg["type"] not in {"CHALLENGE", "ERROR"}:
            assert verify_message_hmac(session_key, msg)
        return msg

    try:
        send("HELLO", {}, sign=False)
        ch = recv()
        offset_ms = int(ch["payload"]["server_time_ms"]) - now_ms()
        session_key = derive_session_key("123456", "STU001", ch["payload"]["challenge"], ch["payload"]["kdf_iterations"])
        send("AUTH", {"challenge": ch["payload"]["challenge"]}, sign=True)
        auth_ok = recv()
        assert auth_ok["type"] == "AUTH_OK"
        print("[3] Student STU001 authenticated via PBKDF2 challenge-response.")

        send("PRECHECK_STATUS", {"passed": True, "issues": []})
        time.sleep(0.2)
        delivery = server.distribute_package(["STU001"])
        assert delivery["STU001"] == "Delivered"

        meta = recv()
        assert meta["type"] == "PACKAGE_META"
        chunks = [base64.b64decode(recv()["payload"]["data_b64"]) for _ in range(meta["payload"]["total_chunks"])]
        received_pkg = b"".join(chunks)
        print(f"[4] Encrypted package delivered ({len(received_pkg)} bytes) BEFORE unlock time.")

        send("KEY_REQUEST", {})
        early = recv()
        assert early["payload"]["allowed"] is False
        print(f"[5] Early KEY_REQUEST blocked as expected: {early['payload']['reason']}")

        print(f"[6] Waiting for unlock countdown ({unlock_seconds}s)...")
        while True:
            rem = (unlock_ms - now_ms() + 999) // 1000
            if rem <= 0:
                break
            if rem <= 5 or rem % 15 == 0:
                print(f"    Unlock in {rem}s...")
            time.sleep(min(1.0, max(0.05, (unlock_ms - now_ms()) / 1000.0)))

        send("KEY_REQUEST", {})
        key_resp = recv()
        assert key_resp["payload"]["allowed"] is True
        unwrapped = unwrap_key_from_session(key_resp["payload"]["wrapped_key"], session_key)
        assert encode_grouped_base32(unwrapped) == key_b32

        decrypted = decrypt_paper_bytes(received_pkg, unwrapped)
        assert sha256_bytes(decrypted) == enc["file_sha256"]
        send("PAPER_OPENED", {})
        print("[7] Key released at unlock time, AES-256-GCM decrypted in memory, SHA-256 verified!")

        send("EXAM_END", {"reason": "Demo completed"})
        send("LOGOUT", {"reason": "Demo finished"})
        time.sleep(0.2)

        ok, results = bc.verify_chain()
        assert ok is True
        print(f"[8] Blockchain verified: {len(results)} immutable blocks valid.")
        for block in bc.get_blocks():
            print(f"    Block #{block.index:02d} | {block.event_type:22s} | hash={block.hash[:16]}...")
        return 0
    finally:
        sock.close()
        server.stop()


def main() -> int:
    parser = argparse.ArgumentParser(description="End-to-end ExamSec Blockchain Demo")
    parser.add_argument("--unlock-seconds", type=int, default=120, help="Seconds ahead to schedule unlock (default: 120)")
    parser.add_argument("--port", type=int, default=5050, help="TCP server port (0 for random ephemeral port)")
    parser.add_argument("--server-only", action="store_true", help="Run only Admin server for testing with Java GUI")
    parser.add_argument("--local-demo", action="store_true", help="Run the single-laptop 30-second demo")
    args = parser.parse_args()
    if args.local_demo:
        return run_local_demo()
    return run_demo(args.unlock_seconds, args.port, args.server_only)


if __name__ == "__main__":
    sys.exit(main())
