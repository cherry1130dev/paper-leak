from pathlib import Path

from blockchain import Blockchain
from contract_engine import ContractEngine
from profiles import (
    ExamSession,
    ProfileStore,
    STATUS_CONNECTED,
    STATUS_LOCKED_OUT,
    STATUS_PRECHECK_PASSED,
    STATUS_TAMPERED,
    STATUS_TERMINATED_PHONE,
    StudentProfile,
)


def _setup_fixture(tmp_path: Path):
    bc = Blockchain(tmp_path / "chain.json", difficulty=2)
    profiles = ProfileStore(tmp_path / "profiles.json")
    profiles.add_profile(StudentProfile("STU1", "Alice", "CTR-A", "123456", allowed=True))
    profiles.add_profile(StudentProfile("STU2", "Bob", "CTR-B", "654321", allowed=True))
    profiles.add_profile(StudentProfile("STU3", "Eve", "CTR-A", "111111", allowed=False))
    profiles.update_live_state("STU1", status=STATUS_PRECHECK_PASSED, precheck_passed=True)
    profiles.update_live_state("STU2", status=STATUS_PRECHECK_PASSED, precheck_passed=True)
    profiles.update_live_state("STU3", status=STATUS_PRECHECK_PASSED, precheck_passed=True)

    exam = ExamSession(
        exam_id="CS101",
        unlock_timestamp_ms=1_000_000,
        duration_minutes=60,
        authorized_student_ids=["STU1", "STU2", "STU3"],
        authorized_center_ids=["CTR-A"],
        file_sha256="f" * 64,
        ciphertext_sha256="c" * 64,
        package_sha256="p" * 64,
        package_path="dummy.enc",
        package_size=128,
        exam_key=b"\x01" * 32,
    )
    engine = ContractEngine(bc, profiles)
    return bc, profiles, exam, engine


def test_contract_engine_blocks_early_request_and_logs(tmp_path: Path):
    bc, _, exam, engine = _setup_fixture(tmp_path)
    decision = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=950_000)
    assert decision.allowed is False
    assert decision.event_type == "EARLY_REQUEST_BLOCKED"
    assert bc.chain[-1].event_type == "EARLY_REQUEST_BLOCKED"
    assert bc.chain[-1].data["decision"] == "DENY"


def test_contract_engine_blocks_unauthorized_student_and_center(tmp_path: Path):
    bc, _, exam, engine = _setup_fixture(tmp_path)

    # Unregistered student
    d_unreg = engine.evaluate("KEY_RELEASE", "UNKNOWN", exam, server_time_ms=1_010_000)
    assert not d_unreg.allowed and d_unreg.event_type == "UNAUTHORIZED_BLOCKED"

    # Disallowed student (allowed=False)
    d_dis = engine.evaluate("KEY_RELEASE", "STU3", exam, server_time_ms=1_010_000)
    assert not d_dis.allowed and d_dis.rule_failed == "rule_a_allowed"

    # Unauthorized center (CTR-B)
    d_ctr = engine.evaluate("KEY_RELEASE", "STU2", exam, server_time_ms=1_010_000)
    assert not d_ctr.allowed and d_ctr.rule_failed == "rule_b_center"
    assert len(bc.chain) == 4  # Genesis + 3 decisions


def test_contract_engine_blocks_failed_precheck_destroyed_and_expired(tmp_path: Path):
    bc, profiles, exam, engine = _setup_fixture(tmp_path)

    # Precheck failed
    profiles.update_live_state("STU1", status=STATUS_CONNECTED, precheck_passed=False)
    d_pre = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=1_010_000)
    assert not d_pre.allowed and d_pre.rule_failed == "rule_d_precheck"

    # Destroyed / tampered
    profiles.update_live_state("STU1", status=STATUS_TAMPERED, precheck_passed=True, destroyed=True)
    d_tamper = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=1_010_000)
    assert not d_tamper.allowed and d_tamper.rule_failed == "rule_e_not_destroyed"

    # Expired window
    profiles.update_live_state("STU1", status=STATUS_PRECHECK_PASSED, precheck_passed=True, destroyed=False)
    d_exp = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=exam.end_timestamp_ms + 1)
    assert not d_exp.allowed and d_exp.rule_failed == "rule_c_expired"


def test_contract_engine_allows_preunlock_data_and_unlock_window_key(tmp_path: Path):
    bc, _, exam, engine = _setup_fixture(tmp_path)

    # Before unlock: DATA_RELEASE allowed, KEY_RELEASE denied
    d_data = engine.evaluate("DATA_RELEASE", "STU1", exam, server_time_ms=900_000)
    assert d_data.allowed is True
    assert d_data.event_type == "PACKAGE_SENT"

    # During unlock window: KEY_RELEASE allowed
    d_key = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=1_000_000)
    assert d_key.allowed is True
    assert d_key.event_type == "KEY_RELEASED"
    assert bc.chain[-1].data["decision"] == "ALLOW"


def test_contract_engine_rule_f_blocks_phone_terminated_student(tmp_path: Path):
    bc, profiles, exam, engine = _setup_fixture(tmp_path)
    engine.apply_phone_violation("STU1", exam.exam_id, "CTR-A", 0.95, "d" * 64)

    decision = engine.evaluate("KEY_RELEASE", "STU1", exam, server_time_ms=1_010_000)
    assert not decision.allowed
    assert decision.rule_failed == "rule_f_violation_policy"
    assert profiles.get_live_state("STU1").status == STATUS_TERMINATED_PHONE
