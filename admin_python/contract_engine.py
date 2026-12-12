"""Smart-contract rule engine evaluating and auditing all data and key release decisions."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Literal

from blockchain import Blockchain
from profiles import (
    ExamSession,
    ProfileStore,
    STATUS_LOCKED_OUT,
    STATUS_TAMPERED,
    STATUS_TERMINATED_PHONE,
)

ReleaseAction = Literal["DATA_RELEASE", "KEY_RELEASE"]


@dataclass
class ContractDecision:
    allowed: bool
    event_type: str
    reason: str
    rule_failed: str | None = None


class ContractEngine:
    """
    Evaluates smart-contract rules before any encrypted package or key release:
      a) Requester is a registered, allowed student
      b) Requester belongs to an authorized center ID (and authorized student list for the exam)
      c) Current server time >= unlock time and < unlock time + duration (for KEY_RELEASE;
         for pre-unlock DATA_RELEASE, server time must still be < unlock time + duration)
      d) Student pre-check status == passed
      e) Student is not already destroyed or locked out

    Every decision (allow or deny, with reason) is written as an immutable block to the blockchain.
    """

    def __init__(self, blockchain: Blockchain, profiles: ProfileStore) -> None:
        self.blockchain = blockchain
        self.profiles = profiles

    def evaluate(
        self,
        action: ReleaseAction,
        student_id: str,
        exam: ExamSession | None,
        server_time_ms: int | None = None,
    ) -> ContractDecision:
        now_ms = int(time.time() * 1000) if server_time_ms is None else int(server_time_ms)
        profile = self.profiles.get_profile(student_id)
        live = self.profiles.get_live_state(student_id) if profile else None
        exam_id = exam.exam_id if exam else ""
        center_id = profile.center_id if profile else ""

        def deny(event_type: str, rule_failed: str, reason: str) -> ContractDecision:
            self.blockchain.add_event(
                event_type,
                {
                    "action": action,
                    "decision": "DENY",
                    "rule_failed": rule_failed,
                    "reason": reason,
                    "student_id": student_id,
                    "center_id": center_id,
                    "exam_id": exam_id,
                    "server_time_ms": now_ms,
                },
            )
            return ContractDecision(
                allowed=False,
                event_type=event_type,
                reason=reason,
                rule_failed=rule_failed,
            )

        # Rule (a): registered, allowed student
        if profile is None:
            return deny("UNAUTHORIZED_BLOCKED", "rule_a_registered", f"Student '{student_id}' is not registered.")
        if not profile.allowed:
            return deny("UNAUTHORIZED_BLOCKED", "rule_a_allowed", f"Student '{student_id}' is marked disallowed.")

        if exam is None:
            return deny("UNAUTHORIZED_BLOCKED", "exam_not_scheduled", "No active exam session is scheduled.")

        # Rule (b): authorized center ID (and authorized node selection for this exam)
        if exam.authorized_center_ids and profile.center_id not in exam.authorized_center_ids:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_b_center",
                f"Center '{profile.center_id}' is not authorized for exam '{exam.exam_id}'.",
            )
        if exam.authorized_student_ids and student_id not in exam.authorized_student_ids:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_b_student",
                f"Student '{student_id}' is not authorized for exam '{exam.exam_id}'.",
            )

        # Rule (f): violation policy — phone detection permanently blocks key re-release
        if live.status == STATUS_TERMINATED_PHONE:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_f_violation_policy",
                f"Student '{student_id}' was terminated for phone detection.",
            )

        # Rule (e): not already destroyed / locked out / tampered
        assert live is not None
        if live.destroyed or live.locked_out or live.status in {STATUS_LOCKED_OUT, STATUS_TAMPERED}:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_e_not_destroyed",
                f"Student '{student_id}' is locked out or destroyed (status={live.status}).",
            )

        # Rule (d): pre-check status must be passed
        if not live.precheck_passed:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_d_precheck",
                f"Student '{student_id}' has not passed environment pre-check.",
            )

        # Rule (c): time window check
        if now_ms >= exam.end_timestamp_ms:
            return deny(
                "UNAUTHORIZED_BLOCKED",
                "rule_c_expired",
                f"Exam '{exam.exam_id}' window has already ended.",
            )
        if action == "KEY_RELEASE" and now_ms < exam.unlock_timestamp_ms:
            seconds_left = max(1, (exam.unlock_timestamp_ms - now_ms + 999) // 1000)
            return deny(
                "EARLY_REQUEST_BLOCKED",
                "rule_c_before_unlock",
                f"Key requested {seconds_left}s before unlock time.",
            )

        allow_event = "KEY_RELEASED" if action == "KEY_RELEASE" else "PACKAGE_SENT"
        allow_reason = (
            "All smart-contract rules satisfied; key released."
            if action == "KEY_RELEASE"
            else "All smart-contract rules satisfied; encrypted package distribution authorized."
        )
        self.blockchain.add_event(
            allow_event,
            {
                "action": action,
                "decision": "ALLOW",
                "reason": allow_reason,
                "student_id": student_id,
                "center_id": profile.center_id,
                "exam_id": exam.exam_id,
                "server_time_ms": now_ms,
            },
        )
        return ContractDecision(
            allowed=True,
            event_type=allow_event,
            reason=allow_reason,
            rule_failed=None,
        )

    def apply_phone_violation(
        self,
        student_id: str,
        exam_id: str,
        node_id: str,
        confidence: float,
        evidence_sha256: str,
    ) -> ContractDecision:
        """Apply rule #6 and persist the immutable violation trail."""
        profile = self.profiles.get_profile(student_id)
        if profile is None:
            return ContractDecision(
                allowed=False,
                event_type="UNAUTHORIZED_BLOCKED",
                reason="Unknown student.",
                rule_failed="rule_f_violation_policy",
            )

        self.profiles.update_live_state(
            student_id,
            status=STATUS_TERMINATED_PHONE,
            destroyed=True,
        )
        common = {
            "student_id": student_id,
            "exam_id": exam_id,
            "node_id": node_id,
            "confidence": confidence,
            "evidence_sha256": evidence_sha256,
        }
        self.blockchain.add_event("PHONE_DETECTED", common)
        self.blockchain.add_event(
            "EXAM_AUTO_SUBMITTED",
            {**common, "reason": "AUTO_SUBMITTED_PHONE_DETECTED"},
        )
        self.blockchain.add_event(
            "PAPER_DESTROYED",
            {**common, "reason": "VIOLATION_POLICY: key re-release blocked"},
        )
        return ContractDecision(
            allowed=True,
            event_type="PHONE_DETECTED",
            reason="VIOLATION_POLICY applied.",
            rule_failed=None,
        )
