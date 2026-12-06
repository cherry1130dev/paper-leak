"""Cryptographic utilities shared across the Admin server, chain, and protocol."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes

NONCE_SIZE = 12
KEY_SIZE = 32
TAG_SIZE = 16
ADMIN_SALT_SIZE = 16
DEFAULT_ADMIN_ITERATIONS = 200_000
DEFAULT_SESSION_KDF_ITERATIONS = 100_000


def canonical_json(obj: Any) -> str:
    """Serialize any JSON-compatible value canonically with sorted keys and no whitespace."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_bytes(data: bytes) -> str:
    """Return lowercase hexadecimal SHA-256 digest of bytes."""
    return hashlib.sha256(data).hexdigest()


def sha256_file(path: str | Path) -> str:
    """Stream-compute lowercase hexadecimal SHA-256 digest of a file."""
    digest = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            digest.update(chunk)
    return digest.hexdigest()


def hash_password(password: str, iterations: int = DEFAULT_ADMIN_ITERATIONS) -> dict[str, Any]:
    """Hash an admin password with a random salt using PBKDF2-HMAC-SHA256."""
    if not password:
        raise ValueError("Password must not be empty.")
    salt = os.urandom(ADMIN_SALT_SIZE)
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    derived = kdf.derive(password.encode("utf-8"))
    return {
        "algorithm": "PBKDF2-HMAC-SHA256",
        "iterations": iterations,
        "salt_hex": salt.hex(),
        "hash_hex": derived.hex(),
    }


def verify_password(password: str, record: dict[str, Any]) -> bool:
    """Verify a password against a stored PBKDF2 password record in constant time."""
    if not password or not record:
        return False
    try:
        salt = bytes.fromhex(record["salt_hex"])
        expected = bytes.fromhex(record["hash_hex"])
        iterations = int(record["iterations"])
    except (KeyError, ValueError, TypeError):
        return False

    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=len(expected),
        salt=salt,
        iterations=iterations,
    )
    derived = kdf.derive(password.encode("utf-8"))
    return hmac.compare_digest(derived, expected)


def generate_exam_key() -> bytes:
    """Generate a cryptographically random 256-bit (32-byte) AES key."""
    return os.urandom(KEY_SIZE)


def encode_grouped_base32(key: bytes, group_size: int = 4) -> str:
    """Encode a 32-byte key as unpadded grouped uppercase Base32 (XXXX-XXXX-...)."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"Expected {KEY_SIZE}-byte key, got {len(key)} bytes.")
    raw_b32 = base64.b32encode(key).decode("ascii").rstrip("=")
    return "-".join(raw_b32[i : i + group_size] for i in range(0, len(raw_b32), group_size))


def decode_grouped_base32(grouped: str) -> bytes:
    """Decode grouped Base32 exam key back into 32 raw bytes."""
    cleaned = "".join(ch for ch in grouped.strip().upper() if ch not in {"-", " ", "\t", "\r", "\n", "="})
    if not cleaned:
        raise ValueError("Exam key is empty.")
    pad_len = (-len(cleaned)) % 8
    padded = cleaned + ("=" * pad_len)
    try:
        raw = base64.b32decode(padded, casefold=False)
    except Exception as exc:
        raise ValueError("Invalid Base32 exam key format.") from exc
    if len(raw) != KEY_SIZE:
        raise ValueError(f"Decoded key must be {KEY_SIZE} bytes, got {len(raw)} bytes.")
    return raw


def encrypt_paper_bytes(plaintext: bytes, key: bytes | None = None) -> dict[str, Any]:
    """
    Encrypt plaintext bytes using AES-256-GCM with a random 12-byte nonce.

    Returns dict containing:
      - key: 32-byte AES key
      - nonce: 12-byte GCM nonce
      - package: nonce (12B) + ciphertext + tag (16B)
      - file_sha256: SHA-256 of original plaintext
      - ciphertext_sha256: SHA-256 of ciphertext + tag
      - package_sha256: SHA-256 of full package (nonce + ciphertext + tag)
    """
    if key is None:
        key = generate_exam_key()
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes.")

    nonce = os.urandom(NONCE_SIZE)
    aesgcm = AESGCM(key)
    ciphertext_and_tag = aesgcm.encrypt(nonce, plaintext, None)
    package = nonce + ciphertext_and_tag

    return {
        "key": key,
        "nonce": nonce,
        "package": package,
        "file_sha256": sha256_bytes(plaintext),
        "ciphertext_sha256": sha256_bytes(ciphertext_and_tag),
        "package_sha256": sha256_bytes(package),
    }


def decrypt_paper_bytes(package: bytes, key: bytes) -> bytes:
    """Decrypt package (nonce + ciphertext + 16-byte tag) with AES-256-GCM."""
    if len(key) != KEY_SIZE:
        raise ValueError(f"AES-256 key must be {KEY_SIZE} bytes.")
    if len(package) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Encrypted package is truncated or malformed.")
    nonce = package[:NONCE_SIZE]
    ciphertext_and_tag = package[NONCE_SIZE:]
    aesgcm = AESGCM(key)
    return aesgcm.decrypt(nonce, ciphertext_and_tag, None)


def derive_session_key(
    enrollment_pin: str,
    student_id: str,
    challenge_hex: str,
    iterations: int = DEFAULT_SESSION_KDF_ITERATIONS,
) -> bytes:
    """
    Derive a 32-byte per-session key using PBKDF2-HMAC-SHA256 from PIN + challenge.
    Salt format: 'ExamSec-Session:<student_id>:<challenge_hex>' (UTF-8).
    """
    if not enrollment_pin:
        raise ValueError("Enrollment PIN must not be empty.")
    salt = f"ExamSec-Session:{student_id}:{challenge_hex}".encode("utf-8")
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=KEY_SIZE,
        salt=salt,
        iterations=iterations,
    )
    return kdf.derive(enrollment_pin.encode("utf-8"))


def canonical_message_string(
    msg_type: str,
    student_id: str,
    exam_id: str,
    nonce: str,
    timestamp: int,
    payload: dict[str, Any] | None,
) -> str:
    """Build canonical HMAC signing input matching the Java client implementation."""
    payload_json = canonical_json(payload or {})
    return f"{msg_type}|{student_id}|{exam_id}|{nonce}|{int(timestamp)}|{payload_json}"


def compute_message_hmac(
    session_key: bytes,
    msg_type: str,
    student_id: str,
    exam_id: str,
    nonce: str,
    timestamp: int,
    payload: dict[str, Any] | None,
) -> str:
    """Compute lowercase hex HMAC-SHA256 over canonical protocol fields."""
    message = canonical_message_string(msg_type, student_id, exam_id, nonce, timestamp, payload).encode("utf-8")
    return hmac.new(session_key, message, hashlib.sha256).hexdigest()


def verify_message_hmac(session_key: bytes, envelope: dict[str, Any]) -> bool:
    """Verify HMAC-SHA256 on a received message envelope using constant-time compare."""
    received_hmac = envelope.get("hmac", "")
    if not isinstance(received_hmac, str) or len(received_hmac) != 64:
        return False
    try:
        expected = compute_message_hmac(
            session_key=session_key,
            msg_type=str(envelope["type"]),
            student_id=str(envelope["student_id"]),
            exam_id=str(envelope["exam_id"]),
            nonce=str(envelope["nonce"]),
            timestamp=int(envelope["timestamp"]),
            payload=envelope.get("payload") or {},
        )
    except (KeyError, TypeError, ValueError):
        return False
    return hmac.compare_digest(expected, received_hmac.lower())


def wrap_key_for_session(exam_key: bytes, session_key: bytes) -> str:
    """Wrap the 32-byte exam key using AES-256-GCM under session_key, returning Base64."""
    if len(exam_key) != KEY_SIZE or len(session_key) != KEY_SIZE:
        raise ValueError("Both exam_key and session_key must be 32 bytes.")
    nonce = os.urandom(NONCE_SIZE)
    wrapped = AESGCM(session_key).encrypt(nonce, exam_key, None)
    return base64.b64encode(nonce + wrapped).decode("ascii")


def unwrap_key_from_session(wrapped_b64: str, session_key: bytes) -> bytes:
    """Unwrap Base64 AES-256-GCM wrapped exam key under session_key."""
    raw = base64.b64decode(wrapped_b64.encode("ascii"))
    if len(raw) < NONCE_SIZE + TAG_SIZE:
        raise ValueError("Wrapped key is malformed.")
    nonce = raw[:NONCE_SIZE]
    ciphertext_and_tag = raw[NONCE_SIZE:]
    key = AESGCM(session_key).decrypt(nonce, ciphertext_and_tag, None)
    if len(key) != KEY_SIZE:
        raise ValueError("Unwrapped key length is invalid.")
    return key


def generate_nonce_hex(num_bytes: int = 16) -> str:
    """Generate a random hexadecimal nonce."""
    return secrets.token_hex(num_bytes)


def secure_delete_file(path: str | Path) -> bool:
    """Overwrite a file with random bytes, flush to disk, and delete it."""
    target = Path(path)
    if not target.exists() or not target.is_file():
        return False
    size = target.stat().st_size
    if size > 0:
        with open(target, "r+b") as f:
            remaining = size
            while remaining > 0:
                chunk = min(65536, remaining)
                f.write(os.urandom(chunk))
                remaining -= chunk
            f.flush()
            os.fsync(f.fileno())
    target.unlink()
    return True
