"""Student profile management, live status tracking, exam state, and admin auth persistence."""

from __future__ import annotations

import json
import os
import re
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any

from crypto_utils import hash_password, verify_password

STATUS_OFFLINE = "Offline"
STATUS_CONNECTED = "Connected"
STATUS_PRECHECK_PASSED = "Pre-check passed"
STATUS_PAPER_RECEIVED = "Paper received"
STATUS_UNLOCKED = "Unlocked"
STATUS_LOCKED_OUT = "Locked-out"
STATUS_TAMPERED = "Tampered"
STATUS_TERMINATED_PHONE = "TERMINATED - PHONE"
STATUS_EXAM_CLOSED_PHONE = "EXAM CLOSED - PHONE"
STATUS_COMPLETED = "Completed"

ALL_LIVE_STATUSES = (
    STATUS_OFFLINE,
    STATUS_CONNECTED,
    STATUS_PRECHECK_PASSED,
    STATUS_PAPER_RECEIVED,
    STATUS_UNLOCKED,
    STATUS_LOCKED_OUT,
    STATUS_TAMPERED,
    STATUS_TERMINATED_PHONE,
    STATUS_EXAM_CLOSED_PHONE,
    STATUS_COMPLETED,
)


@dataclass
class StudentProfile:
    student_id: str
    name: str
    center_id: str
    enrollment_pin: str
    allowed: bool = True

    def validate(self) -> None:
        if not self.student_id or not re.fullmatch(r"[A-Za-z0-9_-]{2,32}", self.student_id):
            raise ValueError("Student ID must be 2-32 alphanumeric, '_' or '-' characters.")
        if not self.name or not self.name.strip():
            raise ValueError("Student name must not be empty.")
        if not self.center_id or not self.center_id.strip():
            raise ValueError("Center ID must not be empty.")
        if not re.fullmatch(r"\d{6}", self.enrollment_pin):
            raise ValueError("Enrollment PIN must be exactly 6 digits.")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "StudentProfile":
        return cls(
            student_id=str(raw["student_id"]),
            name=str(raw["name"]),
            center_id=str(raw["center_id"]),
            enrollment_pin=str(raw["enrollment_pin"]),
            allowed=bool(raw.get("allowed", True)),
        )


@dataclass
class StudentLiveState:
    status: str = STATUS_OFFLINE
    precheck_passed: bool = False
    precheck_issues: list[str] = field(default_factory=list)
    delivery_status: str = "Not sent"
    wrong_attempts: int = 0
    destroyed: bool = False
    locked_out: bool = False
    remote_addr: str = ""
    last_seen_ms: int = 0
    camera_last_seen_ms: int = 0


@dataclass
class ExamSession:
    exam_id: str
    unlock_timestamp_ms: int
    duration_minutes: int
    authorized_student_ids: list[str]
    authorized_center_ids: list[str]
    file_sha256: str
    ciphertext_sha256: str
    package_sha256: str
    package_path: str
    package_size: int
    exam_key: bytes

    @property
    def end_timestamp_ms(self) -> int:
        return self.unlock_timestamp_ms + (self.duration_minutes * 60 * 1000)


class AdminAuthStore:
    """Persists and verifies salted PBKDF2 admin credentials."""

    def __init__(self, auth_path: str | Path, iterations: int = 200_000) -> None:
        self.auth_path = Path(auth_path)
        self.iterations = iterations

    def has_admin(self) -> bool:
        if not self.auth_path.exists():
            return False
        try:
            data = json.loads(self.auth_path.read_text(encoding="utf-8"))
            return bool(data.get("username") and data.get("password_record"))
        except Exception:
            return False

    def create_or_update_admin(self, username: str, password: str) -> None:
        username = username.strip()
        if len(username) < 3:
            raise ValueError("Admin username must be at least 3 characters.")
        if len(password) < 6:
            raise ValueError("Admin password must be at least 6 characters.")
        record = {
            "username": username,
            "password_record": hash_password(password, iterations=self.iterations),
        }
        self.auth_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.auth_path.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(record, indent=2), encoding="utf-8")
        os.replace(tmp, self.auth_path)

    def authenticate(self, username: str, password: str) -> bool:
        if not self.auth_path.exists():
            return False
        try:
            data = json.loads(self.auth_path.read_text(encoding="utf-8"))
        except Exception:
            return False
        if data.get("username") != username.strip():
            return False
        return verify_password(password, data.get("password_record", {}))


class ProfileStore:
    """Thread-safe persistent student profile manager and live connection status tracker."""

    def __init__(self, profiles_path: str | Path) -> None:
        self.profiles_path = Path(profiles_path)
        self._lock = threading.RLock()
        self._profiles: dict[str, StudentProfile] = {}
        self._live: dict[str, StudentLiveState] = {}
        self.load()

    def load(self) -> None:
        with self._lock:
            if not self.profiles_path.exists():
                self.profiles_path.parent.mkdir(parents=True, exist_ok=True)
                self._profiles = {}
                self._live = {}
                self._persist()
                return
            data = json.loads(self.profiles_path.read_text(encoding="utf-8"))
            self._profiles = {}
            for item in data:
                prof = StudentProfile.from_dict(item)
                self._profiles[prof.student_id] = prof
                self._live.setdefault(prof.student_id, StudentLiveState())

    def _persist(self) -> None:
        self.profiles_path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.profiles_path.with_suffix(".json.tmp")
        serialized = json.dumps([p.to_dict() for p in self._profiles.values()], indent=2)
        with open(tmp, "w", encoding="utf-8") as f:
            f.write(serialized)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, self.profiles_path)

    def add_profile(self, profile: StudentProfile) -> None:
        profile.validate()
        with self._lock:
            if profile.student_id in self._profiles:
                raise ValueError(f"Student ID '{profile.student_id}' already exists.")
            self._profiles[profile.student_id] = profile
            self._live[profile.student_id] = StudentLiveState()
            self._persist()

    def update_profile(self, profile: StudentProfile) -> None:
        profile.validate()
        with self._lock:
            if profile.student_id not in self._profiles:
                raise KeyError(f"Student ID '{profile.student_id}' not found.")
            self._profiles[profile.student_id] = profile
            self._live.setdefault(profile.student_id, StudentLiveState())
            self._persist()

    def delete_profile(self, student_id: str) -> None:
        with self._lock:
            if student_id not in self._profiles:
                raise KeyError(f"Student ID '{student_id}' not found.")
            del self._profiles[student_id]
            self._live.pop(student_id, None)
            self._persist()

    def get_profile(self, student_id: str) -> StudentProfile | None:
        with self._lock:
            return self._profiles.get(student_id)

    def list_profiles(self) -> list[StudentProfile]:
        with self._lock:
            return list(self._profiles.values())

    def get_live_state(self, student_id: str) -> StudentLiveState:
        with self._lock:
            return self._live.setdefault(student_id, StudentLiveState())

    def update_live_state(self, student_id: str, **updates: Any) -> StudentLiveState:
        with self._lock:
            state = self._live.setdefault(student_id, StudentLiveState())
            for k, v in updates.items():
                setattr(state, k, v)
            state.last_seen_ms = int(time.time() * 1000)
            return state

    def reset_exam_states(self) -> None:
        """Reset transient delivery/unlock/lockout flags for a newly scheduled exam."""
        with self._lock:
            for state in self._live.values():
                state.delivery_status = "Not sent"
                state.wrong_attempts = 0
                state.destroyed = False
                state.locked_out = False
                if state.status in {
                    STATUS_PAPER_RECEIVED,
                    STATUS_UNLOCKED,
                    STATUS_LOCKED_OUT,
                    STATUS_TAMPERED,
                    STATUS_TERMINATED_PHONE,
                    STATUS_EXAM_CLOSED_PHONE,
                    STATUS_COMPLETED,
                }:
                    state.status = STATUS_PRECHECK_PASSED if state.precheck_passed else STATUS_CONNECTED

    def snapshot(self) -> list[tuple[StudentProfile, StudentLiveState]]:
        with self._lock:
            return [
                (prof, self._live.setdefault(prof.student_id, StudentLiveState()))
                for prof in self._profiles.values()
            ]
