"""Multi-threaded TCP JSON-lines protocol server for Admin <-> Student communication."""

from __future__ import annotations

import base64
import binascii
import json
import random
import secrets
import socket
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable

from blockchain import Blockchain
from contract_engine import ContractEngine
from nodes import ALERT, EXAM_RUNNING, NodeRegistry
from crypto_utils import (
    compute_message_hmac,
    derive_session_key,
    generate_nonce_hex,
    sha256_bytes,
    verify_message_hmac,
    wrap_key_for_session,
)
from profiles import (
    ExamSession,
    ProfileStore,
    STATUS_CONNECTED,
    STATUS_LOCKED_OUT,
    STATUS_OFFLINE,
    STATUS_PAPER_RECEIVED,
    STATUS_PRECHECK_PASSED,
    STATUS_TAMPERED,
    STATUS_COMPLETED,
    STATUS_TERMINATED_PHONE,
    STATUS_EXAM_CLOSED_PHONE,
    STATUS_UNLOCKED,
    StudentProfile,
)


def now_ms() -> int:
    return int(time.time() * 1000)


class ReplayGuard:
    """Thread-safe bounded nonce replay cache with timestamp expiry."""

    def __init__(self, ttl_ms: int = 120_000, max_entries: int = 20_000) -> None:
        self.ttl_ms = ttl_ms
        self.max_entries = max_entries
        self._lock = threading.Lock()
        self._seen: dict[str, int] = {}
        self._order: deque[tuple[str, int]] = deque()

    def check_and_record(self, nonce: str, current_ms: int) -> bool:
        """Return True if nonce is fresh and record it; False if replayed or empty."""
        if not nonce or len(nonce) < 16:
            return False
        with self._lock:
            while self._order and (
                self._order[0][1] < current_ms - self.ttl_ms or len(self._order) > self.max_entries
            ):
                old_nonce, old_ts = self._order.popleft()
                if self._seen.get(old_nonce) == old_ts:
                    del self._seen[old_nonce]
            if nonce in self._seen:
                return False
            self._seen[nonce] = current_ms
            self._order.append((nonce, current_ms))
            return True


class ClientHandler(threading.Thread):
    """Per-client TCP socket handler thread."""

    def __init__(self, server: "AdminTCPServer", conn: socket.socket, addr: tuple[str, int]) -> None:
        super().__init__(daemon=True, name=f"Client-{addr[0]}:{addr[1]}")
        self.server = server
        self.conn = conn
        self.addr = addr
        self.send_lock = threading.Lock()
        self._close_lock = threading.Lock()
        self._closed = False
        self.running = True

        self.student_id: str | None = None
        self.node_id: str | None = None
        self.session_key: bytes | None = None
        self.challenge_hex: str | None = None
        self.authenticated = False
        self.last_proctor_heartbeat_ms = 0
        self.camera_lost_logged = False

    def send_envelope(
        self,
        msg_type: str,
        payload: dict[str, Any] | None = None,
        exam_id: str = "",
        sign: bool = True,
    ) -> bool:
        """Serialize and send a JSON-lines message envelope safely."""
        ts = now_ms()
        nonce = generate_nonce_hex(16)
        student_id = self.student_id or ""
        body_payload = payload if payload is not None else {}
        sig = ""
        if sign:
            if self.session_key is None:
                raise RuntimeError("Cannot sign message before session_key derivation.")
            sig = compute_message_hmac(
                self.session_key,
                msg_type,
                student_id,
                exam_id,
                nonce,
                ts,
                body_payload,
            )
        envelope = {
            "type": msg_type,
            "student_id": student_id,
            "exam_id": exam_id,
            "nonce": nonce,
            "timestamp": ts,
            "payload": body_payload,
            "hmac": sig,
        }
        line = (json.dumps(envelope, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
        try:
            with self.send_lock:
                self.conn.sendall(line)
            return True
        except OSError:
            return False

    def run(self) -> None:
        reader = self.conn.makefile("r", encoding="utf-8", errors="replace")
        try:
            while self.running:
                raw_line = reader.readline()
                if not raw_line:
                    break
                raw_line = raw_line.strip()
                if not raw_line:
                    continue
                try:
                    msg = json.loads(raw_line)
                except json.JSONDecodeError:
                    self._send_error("MALFORMED_JSON", "Invalid JSON message.", sign=self.authenticated)
                    continue
                if not isinstance(msg, dict):
                    self._send_error("INVALID_MESSAGE", "Envelope must be a JSON object.", sign=self.authenticated)
                    continue
                self._dispatch(msg)
        except OSError:
            pass
        finally:
            self.close()

    def _send_error(self, code: str, message: str, sign: bool = False) -> None:
        self.send_envelope(
            "ERROR",
            {"code": code, "message": message},
            exam_id=self.server.current_exam_id(),
            sign=sign and self.session_key is not None,
        )

    def _validate_security_envelope(self, msg: dict[str, Any], require_hmac: bool = True) -> tuple[bool, str]:
        for field in ("type", "student_id", "exam_id", "nonce", "timestamp", "payload", "hmac"):
            if field not in msg:
                return False, f"Missing envelope field '{field}'."
        current = now_ms()
        try:
            ts = int(msg["timestamp"])
        except (TypeError, ValueError):
            return False, "Invalid timestamp."

        if require_hmac:
            skew_limit_ms = self.server.clock_skew_seconds * 1000
            if abs(current - ts) > skew_limit_ms:
                return False, f"Clock skew exceeded ({abs(current - ts)} ms > {skew_limit_ms} ms)."

        nonce = str(msg["nonce"])
        if not self.server.replay_guard.check_and_record(nonce, current):
            return False, "Replayed or invalid nonce."

        if require_hmac:
            if self.session_key is None:
                return False, "Unauthenticated session."
            if not verify_message_hmac(self.session_key, msg):
                return False, "HMAC verification failed."

        return True, "OK"

    def _dispatch(self, msg: dict[str, Any]) -> None:
        msg_type = str(msg.get("type", ""))
        if msg_type == "HELLO":
            self._handle_hello(msg)
            return
        if msg_type == "AUTH":
            self._handle_auth(msg)
            return

        if not self.authenticated or not self.student_id:
            self._send_error("UNAUTHENTICATED", "Complete challenge-response AUTH first.", sign=False)
            return

        ok, reason = self._validate_security_envelope(msg, require_hmac=True)
        if not ok:
            self._send_error("SECURITY_REJECTED", reason, sign=True)
            return
        if str(msg.get("student_id")) != self.student_id:
            self._send_error("IDENTITY_MISMATCH", "student_id does not match authenticated session.", sign=True)
            return

        payload = msg.get("payload") or {}
        if not isinstance(payload, dict):
            self._send_error("INVALID_PAYLOAD", "payload must be an object.", sign=True)
            return

        handlers = {
            "TIME_SYNC": self._handle_time_sync,
            "PRECHECK_STATUS": self._handle_precheck_status,
            "KEY_REQUEST": self._handle_key_request,
            "WRONG_KEY": self._handle_wrong_key,
            "PAPER_OPENED": self._handle_paper_opened,
            "TAMPER": self._handle_tamper,
            "EXAM_END": self._handle_exam_end,
            "LOGOUT": self._handle_logout,
            "VIOLATION": self._handle_violation,
            "PROCTOR_HEARTBEAT": self._handle_proctor_heartbeat,
            "ADMIN_ALERT_ACK": self._handle_alert_ack,
            "NODE_HELLO": self._handle_node_hello,
        }
        handler = handlers.get(msg_type)
        if handler is None:
            self._send_error("UNKNOWN_TYPE", f"Unsupported message type '{msg_type}'.", sign=True)
            return
        handler(payload, msg)

    def _handle_hello(self, msg: dict[str, Any]) -> None:
        ok, reason = self._validate_security_envelope(msg, require_hmac=False)
        if not ok:
            self._send_error("HELLO_REJECTED", reason, sign=False)
            return

        student_id = str(msg.get("student_id", "")).strip()
        node_id = str((msg.get("payload") or {}).get("node_id", "")).strip()
        if node_id:
            self.node_id = node_id
        profile = self.server.profiles.get_profile(student_id)
        if profile is None:
            self.server.blockchain.add_event(
                "UNAUTHORIZED_BLOCKED",
                {
                    "stage": "HELLO",
                    "decision": "DENY",
                    "reason": f"Unregistered student '{student_id}' attempted connection.",
                    "student_id": student_id,
                    "remote_addr": f"{self.addr[0]}:{self.addr[1]}",
                },
            )
            self._send_error("UNKNOWN_STUDENT", "Student profile not found on server.", sign=False)
            self.running = False
            return

        self.student_id = student_id
        self.challenge_hex = secrets.token_hex(32)
        self.session_key = derive_session_key(
            enrollment_pin=profile.enrollment_pin,
            student_id=student_id,
            challenge_hex=self.challenge_hex,
            iterations=self.server.kdf_iterations,
        )
        self.send_envelope(
            "CHALLENGE",
            {
                "challenge": self.challenge_hex,
                "kdf_iterations": self.server.kdf_iterations,
                "server_time_ms": now_ms(),
                "allow_internal_camera": self.server.allow_internal_camera,
                "max_wrong_attempts": self.server.max_wrong_attempts,
            },
            exam_id=self.server.current_exam_id(),
            sign=False,
        )

    def _handle_auth(self, msg: dict[str, Any]) -> None:
        if not self.student_id or not self.session_key or not self.challenge_hex:
            self._send_error("AUTH_OUT_OF_ORDER", "Send HELLO before AUTH.", sign=False)
            return

        ok, reason = self._validate_security_envelope(msg, require_hmac=True)
        if not ok:
            self.server.blockchain.add_event(
                "UNAUTHORIZED_BLOCKED",
                {
                    "stage": "AUTH",
                    "decision": "DENY",
                    "reason": f"Authentication failed for '{self.student_id}': {reason}",
                    "student_id": self.student_id,
                    "remote_addr": f"{self.addr[0]}:{self.addr[1]}",
                },
            )
            self._send_error("AUTH_FAILED", "Authentication failed (invalid PIN or security check).", sign=False)
            self.running = False
            return

        payload = msg.get("payload") or {}
        if payload.get("challenge") != self.challenge_hex:
            self._send_error("AUTH_FAILED", "Challenge mismatch.", sign=False)
            self.running = False
            return

        profile = self.server.profiles.get_profile(self.student_id)
        if profile is None or not profile.allowed:
            self.server.blockchain.add_event(
                "UNAUTHORIZED_BLOCKED",
                {
                    "stage": "AUTH",
                    "decision": "DENY",
                    "reason": f"Student '{self.student_id}' is disallowed.",
                    "student_id": self.student_id,
                },
            )
            self._send_error("NOT_ALLOWED", "Student profile is disabled by administrator.", sign=True)
            self.running = False
            return

        self.authenticated = True
        auth_node = str(payload.get("node_id", "")).strip()
        if auth_node:
            self.node_id = auth_node
        self.server.register_client(self.student_id, self)

        live = self.server.profiles.get_live_state(self.student_id)
        if payload.get("crash_leftover"):
            self.server.profiles.update_live_state(
                self.student_id,
                status=STATUS_TAMPERED,
                destroyed=True,
                remote_addr=f"{self.addr[0]}:{self.addr[1]}",
            )
            self.server.blockchain.add_event(
                "TAMPER_DETECTED",
                {
                    "student_id": self.student_id,
                    "exam_id": self.server.current_exam_id(),
                    "reason": "Client reported leftover package from prior abnormal exit/crash.",
                },
            )
            if self.node_id:
                try:
                    self.server.node_registry.register_login(self.student_id, self.node_id)
                    if self.server.get_exam() is not None:
                        self.server.node_registry.set_state(self.node_id, EXAM_RUNNING)
                except KeyError:
                    self._send_error("UNKNOWN_NODE", f"Node '{self.node_id}' is not registered.", sign=True)
                    self.running = False
                    return
            self.send_envelope(
                "DESTROY",
                {"reason": "Abnormal prior shutdown detected; session locked."},
                exam_id=self.server.current_exam_id(),
                sign=True,
            )
            self.server.notify_ui()
            return

        if live.destroyed or live.locked_out:
            self.send_envelope(
                "DESTROY",
                {"reason": f"Account is currently {live.status}."},
                exam_id=self.server.current_exam_id(),
                sign=True,
            )
            self.server.notify_ui()
            return

        self.server.profiles.update_live_state(
            self.student_id,
            status=STATUS_CONNECTED,
            precheck_passed=False,
            remote_addr=f"{self.addr[0]}:{self.addr[1]}",
        )
        self.server.blockchain.add_event(
            "STUDENT_CONNECTED",
            {
                "student_id": self.student_id,
                "name": profile.name,
                "center_id": profile.center_id,
                "node_id": self.node_id or profile.center_id,
                "remote_addr": f"{self.addr[0]}:{self.addr[1]}",
            },
        )
        exam = self.server.get_exam()
        exam_info = None
        if exam is not None:
            exam_info = {
                "exam_id": exam.exam_id,
                "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                "duration_minutes": exam.duration_minutes,
                "file_sha256": exam.file_sha256,
                "package_sha256": exam.package_sha256,
            }
        self.send_envelope(
            "AUTH_OK",
            {
                "student_id": profile.student_id,
                "name": profile.name,
                "center_id": profile.center_id,
                "server_time_ms": now_ms(),
                "exam": exam_info,
            },
            exam_id=self.server.current_exam_id(),
            sign=True,
        )
        self.server.notify_ui()

    def _handle_time_sync(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        self.send_envelope(
            "TIME_SYNC",
            {
                "server_time_ms": now_ms(),
                "client_timestamp": int(msg["timestamp"]),
            },
            exam_id=self.server.current_exam_id(),
            sign=True,
        )

    def _handle_precheck_status(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        passed = bool(payload.get("passed", False))
        issues = [str(i) for i in (payload.get("issues") or [])]
        warnings = [str(w) for w in (payload.get("warnings") or [])]
        live = self.server.profiles.get_live_state(self.student_id)

        if live.destroyed or live.locked_out:
            self.send_envelope(
                "DESTROY",
                {"reason": f"Session locked ({live.status})."},
                exam_id=self.server.current_exam_id(),
                sign=True,
            )
            return

        if passed:
            was_passed = live.precheck_passed
            new_status = (
                live.status
                if live.status in {STATUS_PAPER_RECEIVED, STATUS_UNLOCKED}
                else STATUS_PRECHECK_PASSED
            )
            self.server.profiles.update_live_state(
                self.student_id,
                status=new_status,
                precheck_passed=True,
                precheck_issues=warnings,
            )
            if not was_passed:
                event_data: dict[str, Any] = {
                    "student_id": self.student_id,
                    "exam_id": self.server.current_exam_id(),
                }
                if warnings:
                    event_data["advisory_warnings"] = warnings
                self.server.blockchain.add_event("PRECHECK_PASSED", event_data)
        else:
            if live.status in {STATUS_PAPER_RECEIVED, STATUS_UNLOCKED}:
                self.server.trigger_tamper(
                    self.student_id,
                    reason="Environment violation detected after paper delivery/open: " + "; ".join(issues),
                    details={"issues": issues},
                )
                return
            self.server.profiles.update_live_state(
                self.student_id,
                status=STATUS_CONNECTED,
                precheck_passed=False,
                precheck_issues=issues,
            )
        self.server.notify_ui()

    def _handle_key_request(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        assert self.session_key is not None
        exam = self.server.get_exam()
        decision = self.server.contract_engine.evaluate(
            action="KEY_RELEASE",
            student_id=self.student_id,
            exam=exam,
            server_time_ms=now_ms(),
        )
        if not decision.allowed:
            self.send_envelope(
                "KEY_RESPONSE",
                {
                    "allowed": False,
                    "reason": decision.reason,
                    "event_type": decision.event_type,
                    "server_time_ms": now_ms(),
                },
                exam_id=self.server.current_exam_id(),
                sign=True,
            )
            self.server.notify_ui()
            return

        assert exam is not None
        wrapped = wrap_key_for_session(exam.exam_key, self.session_key)
        self.send_envelope(
            "KEY_RESPONSE",
            {
                "allowed": True,
                "wrapped_key": wrapped,
                "file_sha256": exam.file_sha256,
                "exam_id": exam.exam_id,
                "duration_minutes": exam.duration_minutes,
                "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                "server_time_ms": now_ms(),
            },
            exam_id=exam.exam_id,
            sign=True,
        )
        self.server.notify_ui()

    def _handle_wrong_key(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        live = self.server.profiles.get_live_state(self.student_id)
        attempts = live.wrong_attempts + 1
        self.server.profiles.update_live_state(self.student_id, wrong_attempts=attempts)
        self.server.blockchain.add_event(
            "WRONG_KEY",
            {
                "student_id": self.student_id,
                "exam_id": self.server.current_exam_id(),
                "attempt": attempts,
                "max_attempts": self.server.max_wrong_attempts,
                "reason": str(payload.get("reason", "GCM tag verification failed / wrong key")),
            },
        )
        if attempts >= self.server.max_wrong_attempts:
            self.server.profiles.update_live_state(
                self.student_id,
                status=STATUS_LOCKED_OUT,
                locked_out=True,
                destroyed=True,
            )
            self.server.blockchain.add_event(
                "PAPER_DESTROYED",
                {
                    "student_id": self.student_id,
                    "exam_id": self.server.current_exam_id(),
                    "reason": f"Max wrong key attempts ({self.server.max_wrong_attempts}) reached.",
                },
            )
            self.send_envelope(
                "DESTROY",
                {"reason": f"Locked out after {attempts} invalid key attempts."},
                exam_id=self.server.current_exam_id(),
                sign=True,
            )
        self.server.notify_ui()

    def _handle_paper_opened(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        self.server.profiles.update_live_state(self.student_id, status=STATUS_UNLOCKED)
        self.server.blockchain.add_event(
            "PAPER_OPENED",
            {
                "student_id": self.student_id,
                "exam_id": self.server.current_exam_id(),
            },
        )
        self.server.notify_ui()

    def _handle_tamper(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        reason = str(payload.get("reason", "Client tamper alert"))
        self.server.trigger_tamper(self.student_id, reason=reason, details=payload)

    def _handle_exam_end(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        reason = str(payload.get("reason", "Exam time expired"))
        if reason == "AUTO_SUBMITTED_PHONE_DETECTED":
            return
        event_type = "EXAM_COMPLETED" if reason == "EXAM_COMPLETED" else "EXAM_TIMEOUT"
        self.server.blockchain.add_event(
            event_type,
            {
                "student_id": self.student_id,
                "exam_id": self.server.current_exam_id(),
                "reason": reason,
            },
        )
        live = self.server.profiles.get_live_state(self.student_id)
        if not live.locked_out and not live.destroyed:
            self.server.profiles.update_live_state(
                self.student_id,
                status=STATUS_COMPLETED if event_type == "EXAM_COMPLETED" else (
                    STATUS_PRECHECK_PASSED if live.precheck_passed else STATUS_CONNECTED
                ),
            )
        self.server.notify_ui()

    def _handle_violation(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        violation_type = str(payload.get("type", ""))
        if violation_type != "PHONE_DETECTED":
            self._send_error("INVALID_VIOLATION", "Unsupported violation type.", sign=True)
            return
        node_id = str(payload.get("node_id", self.node_id or ""))
        evidence_sha = str(payload.get("evidence_sha256", ""))
        confidence = float(payload.get("confidence", 0.0))
        evidence_b64 = str(payload.get("evidence_b64", ""))
        if evidence_b64:
            try:
                evidence = base64.b64decode(evidence_b64)
                if sha256_bytes(evidence) != evidence_sha:
                    self._send_error("EVIDENCE_SHA_MISMATCH", "Evidence hash mismatch.", sign=True)
                    return
                evidence_dir = self.server.blockchain.chain_path.parent / "evidence"
                evidence_dir.mkdir(parents=True, exist_ok=True)
                evidence_path = evidence_dir / (
                    f"{self.server.current_exam_id()}_{self.student_id}_{now_ms()}.jpg"
                )
                evidence_path.write_bytes(evidence)
            except (binascii.Error, OSError, ValueError):
                self._send_error("EVIDENCE_INVALID", "Evidence snapshot is invalid.", sign=True)
                return
        self.server.contract_engine.apply_phone_violation(
            self.student_id,
            self.server.current_exam_id(),
            node_id,
            confidence,
            evidence_sha,
        )
        self.server.node_registry.set_state(node_id, ALERT)
        self.server.terminate_all_students(
            triggering_student_id=self.student_id,
            reason="GLOBAL_PHONE_DETECTED",
        )
        self.server.notify_ui()

    def _handle_proctor_heartbeat(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        self.server.blockchain.add_event(
            "PROCTOR_HEARTBEAT",
            {
                "student_id": self.student_id,
                "node_id": str(payload.get("node_id", self.node_id or "")),
                "persons": int(payload.get("persons", 0)),
                "phones": int(payload.get("phones", 0)),
                "timestamp": int(payload.get("ts", now_ms())),
            },
        )
        self.last_proctor_heartbeat_ms = now_ms()
        self.camera_lost_logged = False
        self.server.profiles.update_live_state(
            self.student_id,
            camera_last_seen_ms=self.last_proctor_heartbeat_ms,
        )
        for warning in payload.get("warnings") or []:
            event_type = str(warning)
            if event_type in {"NO_PERSON", "MULTIPLE_PERSONS"}:
                self.server.blockchain.add_event(
                    event_type,
                    {
                        "student_id": self.student_id,
                        "node_id": str(payload.get("node_id", self.node_id or "")),
                        "exam_id": self.server.current_exam_id(),
                    },
                )
        self.server.notify_ui()

    def _handle_alert_ack(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        self.server.notify_ui()

    def _handle_node_hello(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        node_id = str(payload.get("node_id", ""))
        if node_id not in self.server.node_registry.nodes():
            self._send_error("UNKNOWN_NODE", f"Node '{node_id}' is not registered.", sign=True)
            return
        self.node_id = node_id

    def _handle_logout(self, payload: dict[str, Any], msg: dict[str, Any]) -> None:
        assert self.student_id is not None
        self.server.blockchain.add_event(
            "LOGOUT",
            {
                "student_id": self.student_id,
                "exam_id": self.server.current_exam_id(),
                "reason": str(payload.get("reason", "Client logged out")),
            },
        )
        self.running = False

    def close(self) -> None:
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
            self.running = False
            if self.student_id:
                self.server.unregister_client(self.student_id, self)
                if self.node_id:
                    try:
                        self.server.node_registry.register_logout(self.student_id, self.node_id)
                    except KeyError:
                        pass
                live = self.server.profiles.get_live_state(self.student_id)
                if live.status not in {
                    STATUS_LOCKED_OUT,
                    STATUS_TAMPERED,
                    STATUS_TERMINATED_PHONE,
                    STATUS_EXAM_CLOSED_PHONE,
                    STATUS_COMPLETED,
                }:
                    self.server.profiles.update_live_state(
                        self.student_id,
                        status=STATUS_OFFLINE,
                        precheck_passed=False,
                        remote_addr="",
                    )
                self.server.notify_ui()
            try:
                self.conn.close()
            except OSError:
                pass


class AdminTCPServer:
    """Multi-threaded TCP server managing authenticated student exam nodes."""

    def __init__(
        self,
        host: str,
        port: int,
        blockchain: Blockchain,
        profiles: ProfileStore,
        contract_engine: ContractEngine,
        clock_skew_seconds: int = 30,
        chunk_size_bytes: int = 65536,
        kdf_iterations: int = 100_000,
        allow_internal_camera: bool = True,
        max_wrong_attempts: int = 3,
        on_update: Callable[[], None] | None = None,
        node_registry: NodeRegistry | None = None,
    ) -> None:
        self.host = host
        self.port = port
        self.blockchain = blockchain
        self.profiles = profiles
        self.contract_engine = contract_engine
        self.clock_skew_seconds = clock_skew_seconds
        self.chunk_size_bytes = chunk_size_bytes
        self.kdf_iterations = kdf_iterations
        self.allow_internal_camera = allow_internal_camera
        self.max_wrong_attempts = max_wrong_attempts
        self.on_update = on_update
        self.node_registry = node_registry or NodeRegistry(
            self.blockchain.chain_path.parent / "nodes.json",
            self.blockchain,
            self.profiles,
        )

        self.replay_guard = ReplayGuard(ttl_ms=max(60_000, clock_skew_seconds * 4000))
        self._state_lock = threading.RLock()
        self._clients: dict[str, ClientHandler] = {}
        self._exam: ExamSession | None = None
        self._server_sock: socket.socket | None = None
        self._accept_thread: threading.Thread | None = None
        self._heartbeat_thread: threading.Thread | None = None
        self._running = False


    def notify_ui(self) -> None:
        if self.on_update is not None:
            try:
                self.on_update()
            except Exception:
                pass

    def start(self) -> int:
        with self._state_lock:
            if self._running:
                return self.port
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((self.host, self.port))
            sock.listen(64)
            sock.settimeout(0.5)
            self._server_sock = sock
            self.port = int(sock.getsockname()[1])
            self._running = True
            self._accept_thread = threading.Thread(target=self._accept_loop, daemon=True, name="AdminTCPAccept")
            self._accept_thread.start()
            self._heartbeat_thread = threading.Thread(
                target=self._heartbeat_watch_loop,
                daemon=True,
                name="CameraHeartbeatWatch",
            )
            self._heartbeat_thread.start()
            return self.port

    def stop(self) -> None:
        with self._state_lock:
            self._running = False
            if self._server_sock is not None:
                try:
                    self._server_sock.close()
                except OSError:
                    pass
                self._server_sock = None
            clients = list(self._clients.values())
        for client in clients:
            client.close()
        if self._accept_thread is not None and self._accept_thread.is_alive():
            self._accept_thread.join(timeout=2.0)
        if self._heartbeat_thread is not None and self._heartbeat_thread.is_alive():
            self._heartbeat_thread.join(timeout=2.0)

    def simulate_dummy_nodes(self) -> None:
        """Open lightweight authenticated virtual-student connections."""
        for index, node_id in enumerate(("CTR-01", "CTR-02", "CTR-03"), start=1):
            student_id = f"DUMMY-{index}"
            try:
                self.profiles.add_profile(
                    StudentProfile(student_id, f"Virtual Student {index}", node_id, "123456", allowed=True)
                )
            except ValueError:
                pass
            threading.Thread(
                target=self._run_dummy_client,
                args=(student_id, node_id),
                daemon=True,
            ).start()

    def _run_dummy_client(self, student_id: str, node_id: str) -> None:
        try:
            with socket.create_connection((self.host, self.port), timeout=5) as sock:
                reader = sock.makefile("r", encoding="utf-8")
                session_key: bytes | None = None

                def send(
                    msg_type: str,
                    payload: dict[str, Any],
                    sign: bool = False,
                    expect_response: bool = True,
                ) -> dict[str, Any]:
                    nonlocal session_key
                    ts = now_ms()
                    nonce = generate_nonce_hex(16)
                    hmac = ""
                    if sign:
                        assert session_key is not None
                        hmac = compute_message_hmac(
                            session_key,
                            msg_type,
                            student_id,
                            self.current_exam_id(),
                            nonce,
                            ts,
                            payload,
                        )
                    envelope = {
                        "type": msg_type,
                        "student_id": student_id,
                        "exam_id": self.current_exam_id(),
                        "nonce": nonce,
                        "timestamp": ts,
                        "payload": payload,
                        "hmac": hmac,
                    }
                    sock.sendall((json.dumps(envelope, separators=(",", ":")) + "\n").encode("utf-8"))
                    if not expect_response:
                        return {}
                    response = json.loads(reader.readline())
                    if sign and session_key is not None:
                        assert verify_message_hmac(session_key, response)
                    return response

                challenge = send("HELLO", {"node_id": node_id})
                payload = challenge["payload"]
                session_key = derive_session_key(
                    "123456",
                    student_id,
                    payload["challenge"],
                    int(payload["kdf_iterations"]),
                )
                auth = send(
                    "AUTH",
                    {"challenge": payload["challenge"], "node_id": node_id, "crash_leftover": False},
                    sign=True,
                )
                if auth["type"] != "AUTH_OK":
                    return
                send("PRECHECK_STATUS", {"passed": True, "issues": []}, sign=True, expect_response=False)
                time.sleep(random.uniform(5.0, 10.0))
                send("LOGOUT", {"reason": "Dummy node demo"}, sign=True, expect_response=False)
        except (AssertionError, json.JSONDecodeError, KeyError, OSError, ValueError):
            return

    def is_running(self) -> bool:
        return self._running

    def _accept_loop(self) -> None:
        while self._running and self._server_sock is not None:
            try:
                conn, addr = self._server_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            handler = ClientHandler(self, conn, addr)
            handler.start()

    def _heartbeat_watch_loop(self) -> None:
        while self._running:
            time.sleep(5)
            if not self._running or self.get_exam() is None:
                continue
            now = now_ms()
            with self._state_lock:
                clients = list(self._clients.values())
            for client in clients:
                if not client.authenticated:
                    continue
                if client.last_proctor_heartbeat_ms == 0:
                    stale = True
                else:
                    stale = now - client.last_proctor_heartbeat_ms > 15_000
                if stale and not client.camera_lost_logged:
                    client.camera_lost_logged = True
                    self.blockchain.add_event(
                        "CAMERA_LOST",
                        {
                            "student_id": client.student_id,
                            "node_id": client.node_id,
                            "exam_id": self.current_exam_id(),
                            "reason": "No proctor heartbeat for 15 seconds.",
                        },
                    )
                    self.notify_ui()

    def register_client(self, student_id: str, handler: ClientHandler) -> None:
        with self._state_lock:
            previous = self._clients.get(student_id)
            if previous is not None and previous is not handler:
                previous.close()
            self._clients[student_id] = handler

    def unregister_client(self, student_id: str, handler: ClientHandler) -> None:
        with self._state_lock:
            if self._clients.get(student_id) is handler:
                del self._clients[student_id]

    def terminate_all_students(self, triggering_student_id: str, reason: str) -> None:
        """Close every authenticated student session after a phone violation."""
        with self._state_lock:
            clients = list(self._clients.values())

        exam_id = self.current_exam_id()
        self.blockchain.add_event(
            "GLOBAL_PHONE_TERMINATION",
            {
                "exam_id": exam_id,
                "triggering_student_id": triggering_student_id,
                "reason": reason,
                "active_students": len(clients),
            },
        )
        for client in clients:
            student_id = client.student_id
            if not student_id:
                continue
            if student_id == triggering_student_id:
                continue
            self.profiles.update_live_state(
                student_id,
                status=STATUS_EXAM_CLOSED_PHONE,
                destroyed=True,
                precheck_passed=False,
            )
            common = {
                "student_id": student_id,
                "exam_id": exam_id,
                "triggering_student_id": triggering_student_id,
                "reason": reason,
            }
            self.blockchain.add_event("EXAM_AUTO_SUBMITTED", common)
            self.blockchain.add_event("PAPER_DESTROYED", common)
            try:
                client.send_envelope(
                    "DESTROY",
                    {
                        "reason": reason,
                        "triggering_student_id": triggering_student_id,
                    },
                    exam_id=exam_id,
                    sign=True,
                )
            except (RuntimeError, OSError):
                pass
            client.running = False
            try:
                client.conn.close()
            except OSError:
                pass
            client.close()

    def set_exam(self, exam: ExamSession) -> None:
        with self._state_lock:
            self._exam = exam
            self.profiles.reset_exam_states()
            clients = list(self._clients.values())

        for node in self.node_registry.snapshot():
            if node.students and node.status != ALERT:
                self.node_registry.set_state(node.node_id, EXAM_RUNNING)

        for client in clients:
            if client.authenticated:
                client.send_envelope(
                    "TIME_SYNC",
                    {
                        "server_time_ms": now_ms(),
                        "exam": {
                            "exam_id": exam.exam_id,
                            "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                            "duration_minutes": exam.duration_minutes,
                            "file_sha256": exam.file_sha256,
                            "package_sha256": exam.package_sha256,
                        },
                    },
                    exam_id=exam.exam_id,
                    sign=True,
                )
        self.notify_ui()

    def get_exam(self) -> ExamSession | None:
        with self._state_lock:
            return self._exam

    def current_exam_id(self) -> str:
        with self._state_lock:
            return self._exam.exam_id if self._exam else ""

    def send_encrypted_key_to_students(self, student_ids: list[str] | None = None) -> dict[str, str]:
        """
        Send the encrypted/wrapped key to eligible connected students:
         - At/after unlock time (and precheck passed): evaluates ContractEngine and sends session-wrapped exam key.
         - Before unlock time: sends a locked-preview token only (actual exam key is NEVER sent early).
        """
        exam = self.get_exam()
        if exam is None:
            raise RuntimeError("No exam session scheduled.")

        targets = student_ids if student_ids is not None else list(exam.authorized_student_ids)
        results: dict[str, str] = {}
        current_ms = now_ms()

        for sid in targets:
            with self._state_lock:
                handler = self._clients.get(sid)
            if handler is None or not handler.authenticated or handler.session_key is None:
                results[sid] = "Skipped (Offline)"
                continue

            profile = self.profiles.get_profile(sid)
            live = self.profiles.get_live_state(sid)
            if profile is None or not profile.allowed or live.destroyed or live.locked_out:
                results[sid] = f"Skipped ({live.status if profile else 'Unknown'})"
                continue

            if current_ms >= exam.unlock_timestamp_ms:
                decision = self.contract_engine.evaluate("KEY_RELEASE", sid, exam, server_time_ms=current_ms)
                if not decision.allowed:
                    handler.send_envelope(
                        "KEY_RESPONSE",
                        {
                            "allowed": False,
                            "reason": decision.reason,
                            "event_type": decision.event_type,
                            "server_time_ms": current_ms,
                        },
                        exam_id=exam.exam_id,
                        sign=True,
                    )
                    results[sid] = f"Blocked: {decision.reason}"
                else:
                    wrapped = wrap_key_for_session(exam.exam_key, handler.session_key)
                    handler.send_envelope(
                        "KEY_RESPONSE",
                        {
                            "allowed": True,
                            "wrapped_key": wrapped,
                            "file_sha256": exam.file_sha256,
                            "exam_id": exam.exam_id,
                            "duration_minutes": exam.duration_minutes,
                            "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                            "server_time_ms": current_ms,
                        },
                        exam_id=exam.exam_id,
                        sign=True,
                    )
                    results[sid] = "Released (Wrapped AES-GCM Key Sent)"
            else:
                # Before unlock time: send an opaque locked reference token (cannot decrypt paper!)
                locked_preview = base64.b64encode(secrets.token_bytes(24)).decode("ascii")
                handler.send_envelope(
                    "KEY_RESPONSE",
                    {
                        "allowed": False,
                        "staged_locked": True,
                        "locked_preview": locked_preview,
                        "exam_id": exam.exam_id,
                        "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                        "server_time_ms": current_ms,
                        "reason": "Encrypted key staged on student terminal (locked until unlock time).",
                    },
                    exam_id=exam.exam_id,
                    sign=True,
                )
                results[sid] = "Staged (Locked until unlock time)"

        self.notify_ui()
        return results

    def distribute_package(self, student_ids: list[str] | None = None) -> dict[str, str]:
        """
        Evaluate smart contract and send encrypted package chunks (64 KB) to selected
        connected students BEFORE unlock time (without ever sending the key).
        """
        exam = self.get_exam()
        if exam is None:
            raise RuntimeError("No exam session scheduled.")

        package_bytes = Path(exam.package_path).read_bytes()
        chunk_size = self.chunk_size_bytes
        total_chunks = max(1, (len(package_bytes) + chunk_size - 1) // chunk_size)

        targets = student_ids if student_ids is not None else list(exam.authorized_student_ids)
        results: dict[str, str] = {}

        for sid in targets:
            with self._state_lock:
                handler = self._clients.get(sid)
            if handler is None or not handler.authenticated:
                self.profiles.update_live_state(sid, delivery_status="Skipped (Offline)")
                results[sid] = "Skipped (Offline)"
                continue

            decision = self.contract_engine.evaluate("DATA_RELEASE", sid, exam, server_time_ms=now_ms())
            if not decision.allowed:
                status_text = f"Blocked: {decision.reason}"
                self.profiles.update_live_state(sid, delivery_status=status_text)
                results[sid] = status_text
                continue

            meta_ok = handler.send_envelope(
                "PACKAGE_META",
                {
                    "exam_id": exam.exam_id,
                    "package_size": len(package_bytes),
                    "chunk_size": chunk_size,
                    "total_chunks": total_chunks,
                    "file_sha256": exam.file_sha256,
                    "ciphertext_sha256": exam.ciphertext_sha256,
                    "package_sha256": exam.package_sha256,
                    "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                    "duration_minutes": exam.duration_minutes,
                },
                exam_id=exam.exam_id,
                sign=True,
            )
            if not meta_ok:
                self.profiles.update_live_state(sid, delivery_status="Send failed (META)")
                results[sid] = "Send failed (META)"
                continue

            send_ok = True
            for idx in range(total_chunks):
                chunk = package_bytes[idx * chunk_size : (idx + 1) * chunk_size]
                ok = handler.send_envelope(
                    "PACKAGE_DATA",
                    {
                        "chunk_index": idx,
                        "total_chunks": total_chunks,
                        "data_b64": base64.b64encode(chunk).decode("ascii"),
                    },
                    exam_id=exam.exam_id,
                    sign=True,
                )
                if not ok:
                    send_ok = False
                    break

            if send_ok:
                self.profiles.update_live_state(
                    sid,
                    status=STATUS_PAPER_RECEIVED,
                    delivery_status=f"Delivered ({len(package_bytes)} B)",
                )
                results[sid] = "Delivered"
            else:
                self.profiles.update_live_state(sid, delivery_status="Send interrupted")
                results[sid] = "Send interrupted"

        self.notify_ui()
        return results

    def trigger_tamper(self, student_id: str, reason: str, details: dict[str, Any] | None = None) -> None:
        self.profiles.update_live_state(
            student_id,
            status=STATUS_TAMPERED,
            destroyed=True,
            locked_out=True,
        )
        self.blockchain.add_event(
            "TAMPER_DETECTED",
            {
                "student_id": student_id,
                "exam_id": self.current_exam_id(),
                "reason": reason,
                "details": details or {},
            },
        )
        self.destroy_student(student_id, reason=f"Tamper detected: {reason}", mark_tampered=True)

    def destroy_student(self, student_id: str, reason: str = "Revoked by Admin", mark_tampered: bool = False) -> None:
        live = self.profiles.get_live_state(student_id)
        new_status = STATUS_TAMPERED if (mark_tampered or live.status == STATUS_TAMPERED) else STATUS_LOCKED_OUT
        self.profiles.update_live_state(
            student_id,
            status=new_status,
            destroyed=True,
            locked_out=True,
        )
        self.blockchain.add_event(
            "PAPER_DESTROYED",
            {
                "student_id": student_id,
                "exam_id": self.current_exam_id(),
                "reason": reason,
            },
        )
        with self._state_lock:
            handler = self._clients.get(student_id)
        if handler is not None and handler.authenticated:
            handler.send_envelope(
                "DESTROY",
                {"reason": reason},
                exam_id=self.current_exam_id(),
                sign=True,
            )
        self.notify_ui()

    def destroy_all(self, reason: str = "Revoked all by Admin") -> None:
        for prof in self.profiles.list_profiles():
            live = self.profiles.get_live_state(prof.student_id)
            with self._state_lock:
                connected = prof.student_id in self._clients
            if connected or live.delivery_status.startswith("Delivered") or live.status != STATUS_OFFLINE:
                self.destroy_student(prof.student_id, reason=reason)
