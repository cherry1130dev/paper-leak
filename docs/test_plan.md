# Test Plan — Question Paper Leakage Prevention Using Blockchain

## 1. Automated Unit & Protocol Tests (Python — `pytest`)
Run via: `python -m pytest admin_python/tests -v`

| Test Suite | Cases Covered | Expected Result |
|---|---|---|
| `test_crypto.py` | Salted PBKDF2 admin password verify; AES-256-GCM round-trip & unique nonces; tag failure on wrong key/bit-flip; Base32 grouped key round-trip; session PBKDF2 + canonical HMAC + AES-GCM key wrapping; `secure_delete_file` | All 6 tests pass |
| `test_blockchain.py` | Genesis creation & difficulty-3 PoW (`000`); chain reload validation; post-hoc tampering of block `data` raises `ChainTamperError` on startup; broken `previous_hash` & PoW flagged across downstream blocks | All 3 tests pass |
| `test_contract_engine.py` | Unregistered & disallowed student (`rule_a`); unauthorized center (`rule_b`); early key request (`EARLY_REQUEST_BLOCKED`); expired window (`rule_c_expired`); failed pre-check (`rule_d`); destroyed/locked-out (`rule_e`); valid pre-unlock `DATA_RELEASE` and unlock-window `KEY_RELEASE`; every decision recorded to chain | All 4 tests pass |
| `test_protocol.py` | Multi-client TCP connect + PBKDF2 handshake; >64 KB multi-chunk `PACKAGE_META`/`PACKAGE_DATA`; early `KEY_REQUEST` denied; unlock-time `KEY_RESPONSE` unwrap & decrypt; wrong-PIN `AUTH_FAILED`; replayed nonce rejected; clock skew > 30s rejected; 3x `WRONG_KEY` triggers `DESTROY` + `Locked-out`; `TAMPER` triggers `DESTROY` + `Tampered` | All 3 tests pass |

## 2. Automated Unit & Cross-Language Tests (Java — `mvn test`)
Run via: `mvn test` inside `student_java/`

| Test Suite | Cases Covered | Expected Result |
|---|---|---|
| `CryptoCrossCompatTest.java` | Fixed Python-generated AES-256-GCM vector decrypted in Java `CryptoService`; `AEADBadTagException` on wrong key or modified ciphertext; PBKDF2 session key, canonical JSON HMAC-SHA256, and wrapped key unwrapping match Python byte-for-byte | All 3 tests pass |
| `WatermarkRendererTest.java` | Semi-transparent diagonal tiled watermark painted over in-memory `BufferedImage`; verifies student ID, name, exam ID, and timestamp formatting | All 2 tests pass |
| `PrecheckServiceTest.java` | Windows `Get-PnpDevice` JSON evaluation for internal vs external cameras (`ALLOW_INTERNAL_CAMERA` true/false); built-in PS/2 vs USB HID keyboard; internet/DNS/Ethernet adapter detection | All 3 tests pass |

## 3. End-to-End & Two-Laptop Offline Acceptance Tests
1. **End-to-End Automated Demo (`python docs/demo_e2e.py`)**:
   - Schedules unlock 2 minutes ahead (`--unlock-seconds 4` for fast run, default `120`), verifies pre-unlock chunk delivery, early key denial on chain, unlock-time decryption, and full chain verification.
2. **Two-Laptop Offline Mobile Hotspot Verification (Manual)**:
   - Laptop A starts Windows Mobile Hotspot (with no internet uplink) and runs Admin GUI (`python admin_python/main.py`).
   - Laptop B disables cellular/Ethernet, connects Wi-Fi to Laptop A's hotspot, launches Student Kiosk (`java -jar student_java/target/student-app-1.0.0.jar`).
   - Plug in a USB keyboard or external USB webcam -> verify Student Kiosk immediately locks with full-screen RED screen listing exact violation; unplug -> transitions to green `ENVIRONMENT OK`.
   - Connect -> distribute encrypted package -> attempt key request early -> verify blocked in Admin blockchain viewer -> wait for unlock -> enter Base32 key -> verify watermarked PDF viewer opens without writing plaintext PDF to disk.
   - Test wrong key 3 times -> verify `DESTROY`, package wiped, student marked `Locked-out`.
   - Test modifying/deleting the `.enc` file in `%LOCALAPPDATA%\ExamSecStudent\private\` -> verify `TamperGuard` wipes it and notifies Admin (`Tampered`).
   - Test force-killing Java (`taskkill /F /IM java.exe`) during exam -> relaunch -> verify leftover `.enc` deleted and `TAMPER_DETECTED` reported on reconnect.
