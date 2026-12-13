"""Immutable local JSON-persisted blockchain with Proof-of-Work and tamper detection."""

from __future__ import annotations

import json
import os
import threading
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from crypto_utils import canonical_json, sha256_bytes

VALID_EVENT_TYPES = frozenset(
    {
        "GENESIS",
        "PAPER_ENCRYPTED",
        "STUDENT_CONNECTED",
        "PRECHECK_PASSED",
        "PACKAGE_SENT",
        "EARLY_REQUEST_BLOCKED",
        "UNAUTHORIZED_BLOCKED",
        "KEY_RELEASED",
        "WRONG_KEY",
        "PAPER_OPENED",
        "TAMPER_DETECTED",
        "PAPER_DESTROYED",
        "EXAM_TIMEOUT",
        "EXAM_COMPLETED",
        "LOGOUT",
        "NODE_ONLINE",
        "NODE_OFFLINE",
        "EXAM_STARTED",
        "PHONE_DETECTED",
        "EXAM_AUTO_SUBMITTED",
        "GLOBAL_PHONE_TERMINATION",
        "ALERT_CLEARED",
        "CAMERA_LOST",
        "NO_PERSON",
        "MULTIPLE_PERSONS",
        "PROCTOR_HEARTBEAT",
    }
)


class ChainTamperError(RuntimeError):
    """Raised when blockchain integrity verification fails."""


def utc_now_iso() -> str:
    """Return current UTC timestamp in ISO-8601 format with millisecond precision."""
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds").replace("+00:00", "Z")


@dataclass
class Block:
    index: int
    timestamp: str
    event_type: str
    data: dict[str, Any]
    previous_hash: str
    nonce: int
    hash: str

    def header_dict(self) -> dict[str, Any]:
        """Return canonical block fields included in the SHA-256 hash."""
        return {
            "index": self.index,
            "timestamp": self.timestamp,
            "event_type": self.event_type,
            "data": self.data,
            "previous_hash": self.previous_hash,
            "nonce": self.nonce,
        }

    def compute_hash(self) -> str:
        """Compute SHA-256 over all block fields using canonical JSON."""
        encoded = canonical_json(self.header_dict()).encode("utf-8")
        return sha256_bytes(encoded)

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "Block":
        required = {"index", "timestamp", "event_type", "data", "previous_hash", "nonce", "hash"}
        missing = required - set(raw.keys())
        if missing:
            raise ChainTamperError(f"Block missing required fields: {sorted(missing)}")
        if not isinstance(raw["data"], dict):
            raise ChainTamperError("Block 'data' field must be a JSON object.")
        return cls(
            index=int(raw["index"]),
            timestamp=str(raw["timestamp"]),
            event_type=str(raw["event_type"]),
            data=raw["data"],
            previous_hash=str(raw["previous_hash"]),
            nonce=int(raw["nonce"]),
            hash=str(raw["hash"]),
        )


@dataclass
class BlockValidationResult:
    index: int
    valid: bool
    reason: str


class Blockchain:
    """Thread-safe local blockchain persisted to chain.json."""

    def __init__(self, chain_path: str | Path, difficulty: int = 3, auto_init: bool = True) -> None:
        if difficulty < 1 or difficulty > 6:
            raise ValueError("PoW difficulty must be between 1 and 6.")
        self.chain_path = Path(chain_path)
        self.difficulty = difficulty
        self.target_prefix = "0" * difficulty
        self._lock = threading.RLock()
        self.chain: list[Block] = []

        if auto_init:
            self.load_or_create()

    def load_or_create(self) -> None:
        """Load chain.json and strictly validate it; create Genesis block if absent."""
        with self._lock:
            if not self.chain_path.exists():
                self.chain_path.parent.mkdir(parents=True, exist_ok=True)
                genesis = self._mine_block(
                    index=0,
                    event_type="GENESIS",
                    data={"message": "Exam Security Blockchain Initialized", "difficulty": self.difficulty},
                    previous_hash="0" * 64,
                )
                self.chain = [genesis]
                self._persist()
                return

            try:
                raw_text = self.chain_path.read_text(encoding="utf-8")
                payload = json.loads(raw_text)
            except Exception as exc:
                raise ChainTamperError(f"Failed to parse {self.chain_path}: {exc}") from exc

            if not isinstance(payload, list) or len(payload) == 0:
                raise ChainTamperError(f"Blockchain file {self.chain_path} is empty or not a JSON list.")

            loaded_blocks = [Block.from_dict(item) for item in payload]
            self.chain = loaded_blocks

            is_valid, results = self.verify_chain()
            if not is_valid:
                errors = [f"Block #{r.index}: {r.reason}" for r in results if not r.valid]
                raise ChainTamperError("Blockchain verification failed on startup:\n" + "\n".join(errors))

    def _mine_block(
        self,
        index: int,
        event_type: str,
        data: dict[str, Any],
        previous_hash: str,
        timestamp: str | None = None,
    ) -> Block:
        ts = timestamp or utc_now_iso()
        nonce = 0
        block = Block(
            index=index,
            timestamp=ts,
            event_type=event_type,
            data=data,
            previous_hash=previous_hash,
            nonce=0,
            hash="",
        )
        while True:
            block.nonce = nonce
            digest = block.compute_hash()
            if digest.startswith(self.target_prefix):
                block.hash = digest
                return block
            nonce += 1

    def add_event(self, event_type: str, data: dict[str, Any] | None = None) -> Block:
        """Mine and append an immutable event block to the chain and persist immediately."""
        if event_type not in VALID_EVENT_TYPES:
            raise ValueError(f"Unsupported blockchain event type: {event_type}")

        with self._lock:
            if not self.chain:
                raise ChainTamperError("Cannot add event: blockchain is not initialized.")
            prev_block = self.chain[-1]
            new_block = self._mine_block(
                index=prev_block.index + 1,
                event_type=event_type,
                data=dict(data or {}),
                previous_hash=prev_block.hash,
            )
            self.chain.append(new_block)
            self._persist()
            return new_block

    def verify_chain(self) -> tuple[bool, list[BlockValidationResult]]:
        """Validate every block's index, hash, previous_hash linkage, and PoW difficulty."""
        with self._lock:
            results: list[BlockValidationResult] = []
            if not self.chain:
                return False, [BlockValidationResult(index=0, valid=False, reason="Chain is empty")]

            all_ok = True
            for i, block in enumerate(self.chain):
                reasons: list[str] = []
                if block.index != i:
                    reasons.append(f"index mismatch (expected {i}, got {block.index})")
                if i == 0:
                    if block.previous_hash != "0" * 64:
                        reasons.append("genesis previous_hash is not 64 zeros")
                else:
                    expected_prev = self.chain[i - 1].hash
                    if block.previous_hash != expected_prev:
                        reasons.append("previous_hash does not match prior block hash")

                recomputed = block.compute_hash()
                if block.hash != recomputed:
                    reasons.append("block hash mismatch (data tampered)")
                if not block.hash.startswith(self.target_prefix):
                    reasons.append(f"proof-of-work invalid (needs prefix '{self.target_prefix}')")

                ok = len(reasons) == 0
                if not ok:
                    all_ok = False
                results.append(
                    BlockValidationResult(
                        index=block.index,
                        valid=ok,
                        reason="OK" if ok else "; ".join(reasons),
                    )
                )
            return all_ok, results

    def get_blocks(self) -> list[Block]:
        """Return a shallow snapshot list of all blocks."""
        with self._lock:
            return list(self.chain)

    def _persist(self) -> None:
        self.chain_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.chain_path.with_suffix(".json.tmp")
        serialized = json.dumps([b.to_dict() for b in self.chain], indent=2, ensure_ascii=False)
        with open(tmp_path, "w", encoding="utf-8") as f:
            f.write(serialized)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, self.chain_path)