"""Live cross-language integration test: Python AdminTCPServer <-> Java Student NetworkClient/Crypto/PDFBox."""

from __future__ import annotations

import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

ROOT_DIR = Path(__file__).resolve().parent.parent.parent
DOCS_DIR = ROOT_DIR / "docs"
JAVA_DIR = ROOT_DIR / "student_java"
if str(DOCS_DIR) not in sys.path:
    sys.path.insert(0, str(DOCS_DIR))

from blockchain import Blockchain
from contract_engine import ContractEngine
from crypto_utils import encode_grouped_base32, encrypt_paper_bytes
from demo_e2e import build_minimal_pdf
from profiles import ExamSession, ProfileStore, STATUS_LOCKED_OUT, StudentProfile
from server import AdminTCPServer, now_ms


def _build_java_classpath() -> str | None:
    classes_dir = JAVA_DIR / "target" / "classes"
    test_classes_dir = JAVA_DIR / "target" / "test-classes"
    shaded_jar = JAVA_DIR / "target" / "student-app-1.0.0.jar"
    if not classes_dir.exists() or not test_classes_dir.exists() or not shaded_jar.exists():
        return None
    return os.pathsep.join([str(test_classes_dir), str(shaded_jar)])


def test_python_server_to_java_client_end_to_end(tmp_path: Path):
    cp = _build_java_classpath()
    if cp is None:
        pytest.skip("Java target classes/JAR not built yet")

    bc = Blockchain(tmp_path / "chain.json", difficulty=2)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.add_profile(StudentProfile("STU1", "Java Integration Student", "CTR-1", "482910", allowed=True))
    engine = ContractEngine(bc, profiles)

    pdf_bytes = build_minimal_pdf("INTEGRATION TEST EXAM", ["Question 1: Verify Python->Java AES-GCM"])
    enc = encrypt_paper_bytes(pdf_bytes)
    pkg_path = tmp_path / "int.enc"
    pkg_path.write_bytes(enc["package"])

    # Unlock 1.8 seconds ahead so Java's first key request is denied, then unlock succeeds
    exam = ExamSession(
        exam_id="INT-2026",
        unlock_timestamp_ms=now_ms() + 1800,
        duration_minutes=30,
        authorized_student_ids=["STU1"],
        authorized_center_ids=["CTR-1"],
        file_sha256=enc["file_sha256"],
        ciphertext_sha256=enc["ciphertext_sha256"],
        package_sha256=enc["package_sha256"],
        package_path=str(pkg_path),
        package_size=len(enc["package"]),
        exam_key=enc["key"],
    )

    server = AdminTCPServer("127.0.0.1", 0, bc, profiles, engine, kdf_iterations=5_000)
    port = server.start()
    server.set_exam(exam)

    private_dir = tmp_path / "java_private"
    key_b32 = encode_grouped_base32(enc["key"])

    # Background coordinator waits for precheck passed, distributes package, waits for PAPER_OPENED, then revokes
    coord_errors: list[str] = []

    def coordinator():
        try:
            deadline = time.time() + 10
            while time.time() < deadline:
                if profiles.get_live_state("STU1").precheck_passed:
                    break
                time.sleep(0.05)
            server.distribute_package(["STU1"])

            deadline = time.time() + 15
            while time.time() < deadline:
                if profiles.get_live_state("STU1").status == "Unlocked":
                    break
                time.sleep(0.05)
            assert profiles.get_live_state("STU1").status == "Unlocked"
            server.destroy_student("STU1", reason="Integration test revoke")
        except Exception as exc:
            coord_errors.append(str(exc))

    t = threading.Thread(target=coordinator, daemon=True)
    t.start()

    try:
        proc = subprocess.run(
            [
                "java",
                "-cp",
                cp,
                "com.examsec.IntegrationHarness",
                "127.0.0.1",
                str(port),
                "STU1",
                "482910",
                key_b32,
                str(private_dir),
            ],
            capture_output=True,
            text=True,
            timeout=25,
        )
        t.join(timeout=5)
        assert not coord_errors, f"Coordinator errors: {coord_errors}"
        assert proc.returncode == 0, f"Java failed:\nSTDOUT:{proc.stdout}\nSTDERR:{proc.stderr}"
        assert "JAVA_INTEGRATION_OK" in proc.stdout

        events = [b.event_type for b in bc.get_blocks()]
        assert "STUDENT_CONNECTED" in events
        assert "PRECHECK_PASSED" in events
        assert "PACKAGE_SENT" in events
        assert "EARLY_REQUEST_BLOCKED" in events
        assert "KEY_RELEASED" in events
        assert "PAPER_OPENED" in events
        assert "PAPER_DESTROYED" in events
        assert profiles.get_live_state("STU1").status == STATUS_LOCKED_OUT
        ok, _ = bc.verify_chain()
        assert ok is True
    finally:
        server.stop()
