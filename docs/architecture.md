# System Architecture — Question Paper Leakage Prevention Using Blockchain

## 1. High-Level Two-Laptop Offline Architecture

```mermaid
flowchart LR
    subgraph AdminLaptop["ADMIN DEVICE (Exam Controller — Python 3 + Tkinter)"]
        GUI["Admin GUI (Login, Profiles, Paper Upload, Countdown, Chain Viewer)"]
        CryptoPy["crypto_utils.py (PBKDF2, AES-256-GCM, Base32, HMAC-SHA256)"]
        Chain["blockchain.py (PoW Difficulty=3, chain.json)"]
        Contract["contract_engine.py (5 Smart-Contract Rules)"]
        Server["server.py (Multi-threaded TCP Server :5050)"]
        GUI --> CryptoPy
        GUI --> Contract
        GUI --> Server
        Contract --> Chain
        Server --> Contract
        Server --> CryptoPy
    end

    subgraph Network["Local Wi-Fi Hotspot (NO Internet)"]
        TCP["TCP JSON-Lines :5050 (HMAC-SHA256 + Nonce Replay Guard + <=30s Skew)"]
    end

    subgraph StudentLaptop["STUDENT DEVICE (Exam Center — Java 17 Kiosk)"]
        Login["LoginFrame (Fullscreen Kiosk + Red Precheck Blocker)"]
        Precheck["PrecheckService (2s loop: Camera, USB Keyboard, No Internet/Adapters)"]
        NetJava["NetworkClient (Socket + PBKDF2 Session Key + HMAC)"]
        CryptoJava["CryptoService (AES/GCM/NoPadding, Base32, SHA-256)"]
        Guard["TamperGuard (App-private .enc monitor + random-byte wipe)"]
        Viewer["PdfViewerFrame + WatermarkRenderer (PDFBox In-Memory Only)"]
        Login --> Precheck
        Login --> NetJava
        NetJava --> Guard
        Login --> CryptoJava
        CryptoJava --> Viewer
    end

    Server <--> TCP <--> NetJava
```

## 2. Authenticated Protocol & Lifecycle Sequence

```mermaid
sequenceDiagram
    participant A as Admin Server (Python)
    participant C as ContractEngine + Blockchain
    participant S as Student Kiosk (Java)

    Note over A,C: Admin uploads PDF, encrypts via AES-256-GCM, deletes plaintext
    A->>C: Add block PAPER_ENCRYPTED (file_sha256, ciphertext_sha256, unlock_ms)

    S->>S: PrecheckService loop (every 2s) passes all hardware/network checks
    S->>A: HELLO (student_id)
    A-->>S: CHALLENGE (32B challenge, kdf_iterations, server_time_ms)
    Note over A,S: Both derive 32B session_key = PBKDF2(PIN, student_id + challenge)
    S->>A: AUTH (HMAC signed with session_key)
    A->>C: Log STUDENT_CONNECTED
    A-->>S: AUTH_OK (student info, exam schedule metadata)

    S->>A: PRECHECK_STATUS (passed=true)
    A->>C: Log PRECHECK_PASSED

    Note over A,S: Before Unlock Time — Package Distribution (NO KEY)
    A->>C: ContractEngine.evaluate(DATA_RELEASE)
    C-->>A: ALLOW (logs PACKAGE_SENT)
    A-->>S: PACKAGE_META + PACKAGE_DATA (64 KB chunks)
    S->>S: Verify package SHA-256 & store ONLY in app-private dir (TamperGuard active)

    S->>A: KEY_REQUEST (before unlock time)
    A->>C: ContractEngine.evaluate(KEY_RELEASE)
    C-->>A: DENY (logs EARLY_REQUEST_BLOCKED)
    A-->>S: KEY_RESPONSE (allowed=false)

    Note over A,S: At Unlock Time
    S->>A: KEY_REQUEST (at/after unlock time)
    A->>C: ContractEngine.evaluate(KEY_RELEASE)
    C-->>A: ALLOW (logs KEY_RELEASED)
    A-->>S: KEY_RESPONSE (allowed=true, wrapped_key = AES-GCM(session_key, exam_key))

    S->>S: Prompt Exam Key -> Decrypt AES-256-GCM in memory -> Verify file SHA-256
    S->>A: PAPER_OPENED
    S->>S: Render pages in-memory via PDFBox + live diagonal watermark

    alt Tamper / Wrong Key >= 3 / Admin Revoke
        S->>A: TAMPER / WRONG_KEY
        A->>C: Log TAMPER_DETECTED + PAPER_DESTROYED
        A-->>S: DESTROY
        S->>S: Overwrite .enc with random bytes, delete, wipe RAM, close session
    else Exam Duration Expires
        S->>S: Wipe decrypted bytes & delete .enc
        S->>A: EXAM_END + LOGOUT
        A->>C: Log EXAM_TIMEOUT + LOGOUT
    end
```
