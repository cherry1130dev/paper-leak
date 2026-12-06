from pathlib import Path
import pytest
from cryptography.exceptions import InvalidTag

from crypto_utils import (
    compute_message_hmac,
    decode_grouped_base32,
    decrypt_paper_bytes,
    derive_session_key,
    encode_grouped_base32,
    encrypt_paper_bytes,
    generate_exam_key,
    hash_password,
    secure_delete_file,
    sha256_bytes,
    unwrap_key_from_session,
    verify_message_hmac,
    verify_password,
    wrap_key_for_session,
)


def test_password_hashing_and_verification():
    rec = hash_password("SuperSecret#2026", iterations=10_000)
    assert verify_password("SuperSecret#2026", rec) is True
    assert verify_password("WrongPassword", rec) is False
    assert verify_password("", rec) is False


def test_aes_gcm_roundtrip_and_nonce_uniqueness():
    key = generate_exam_key()
    plaintext = b"%PDF-1.4 sample exam question paper bytes \x00\xff"
    enc1 = encrypt_paper_bytes(plaintext, key=key)
    enc2 = encrypt_paper_bytes(plaintext, key=key)

    assert enc1["nonce"] != enc2["nonce"]
    assert enc1["package"] != enc2["package"]
    assert len(enc1["nonce"]) == 12
    assert len(enc1["package"]) == 12 + len(plaintext) + 16
    assert enc1["file_sha256"] == sha256_bytes(plaintext)

    decrypted = decrypt_paper_bytes(enc1["package"], key)
    assert decrypted == plaintext


def test_aes_gcm_wrong_key_or_tampered_ciphertext_fails():
    key = generate_exam_key()
    wrong_key = generate_exam_key()
    enc = encrypt_paper_bytes(b"Confidential Question 1", key=key)

    with pytest.raises(InvalidTag):
        decrypt_paper_bytes(enc["package"], wrong_key)

    tampered = bytearray(enc["package"])
    tampered[15] ^= 0x01
    with pytest.raises(InvalidTag):
        decrypt_paper_bytes(bytes(tampered), key)


def test_grouped_base32_roundtrip():
    key = bytes(range(32))
    grouped = encode_grouped_base32(key)
    assert "-" in grouped
    assert all(len(part) == 4 for part in grouped.split("-"))
    assert decode_grouped_base32(grouped) == key
    assert decode_grouped_base32(grouped.lower().replace("-", " ")) == key

    with pytest.raises(ValueError):
        decode_grouped_base32("INVALID-KEY-0189")


def test_session_key_hmac_and_key_wrapping():
    session_key = derive_session_key("482910", "STU001", "a" * 64, iterations=5_000)
    assert len(session_key) == 32

    env = {
        "type": "KEY_REQUEST",
        "student_id": "STU001",
        "exam_id": "CS101",
        "nonce": "0123456789abcdef0123456789abcdef",
        "timestamp": 1700000000000,
        "payload": {"b": 2, "a": "hello"},
    }
    env["hmac"] = compute_message_hmac(
        session_key,
        env["type"],
        env["student_id"],
        env["exam_id"],
        env["nonce"],
        env["timestamp"],
        env["payload"],
    )
    assert verify_message_hmac(session_key, env) is True

    tampered = dict(env, payload={"a": "tampered", "b": 2})
    assert verify_message_hmac(session_key, tampered) is False

    exam_key = generate_exam_key()
    wrapped = wrap_key_for_session(exam_key, session_key)
    assert unwrap_key_from_session(wrapped, session_key) == exam_key


def test_secure_delete_file(tmp_path: Path):
    target = tmp_path / "secret.pdf"
    target.write_bytes(b"SECRET CONTENT" * 100)
    assert secure_delete_file(target) is True
    assert not target.exists()
    assert secure_delete_file(target) is False
