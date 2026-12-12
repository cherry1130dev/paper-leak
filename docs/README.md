# Question Paper Leakage Prevention Using Blockchain

Offline two-laptop desktop system (**Admin Device**: Python 3 + Tkinter + local PoW Blockchain; **Student Device**: Java 17 + Swing + Apache PDFBox + Gson) communicating over authenticated, encrypted TCP sockets (`port 5050`) on a local Wi-Fi hotspot with **no internet**.

## Local Demo Mode (single laptop)

`admin_python/config.json` defaults to `"mode": "LOCAL_DEMO"`. In this mode, Admin
binds to `127.0.0.1:5050`, both student windows connect to localhost, and no
firewall rule, Wi-Fi hotspot, or external device is required.

### Exact steps
1. Install Python dependencies:
   ```powershell
   pip install -r admin_python/requirements.txt
   ```
2. Build/update the student JAR once (Maven may be used while connected for
   dependencies, but runtime remains offline):
   ```powershell
   cd student_java
   mvn package
   cd ..
   ```
3. From the project root, run:
   ```powershell
   python launcher.py
   ```
   The launcher starts the Admin GUI, the localhost CameraHub (`127.0.0.1:5051`),
   and two student windows:
   - `STU001` on `CTR-01` at `0,0`
   - `STU002` on `CTR-02` at `960,0`
4. Create/login to the Admin account, then use the demo controls. Student PINs
   are pre-filled only in demo mode (`123456`); the two student windows still
   require their login action.
5. In either student window, click **Simulate Phone Detected** to exercise the
   immediate violation, auto-submit, wipe, and Admin alert flow.

The CameraHub opens the physical camera once and shares the feed with both
student windows. `camera_mode` is `"SHARED"` in local demo mode. The optional
YOLO weights are `admin_python/models/yolov8n.pt`; download them once while
online, then run offline. If YOLO is unavailable, place MobileNet-SSD
`MobileNetSSD_deploy.prototxt` and `MobileNetSSD_deploy.caffemodel` in the same
models directory.

---

## 1. Prerequisites
- **Admin Laptop**:
  - Python 3.11+ (tested on Python 3.15.2) with Tkinter
  - Python packages: `pip install -r admin_python/requirements.txt` (`cryptography`, `pytest`)
  - *(Optional)* LibreOffice (`soffice`) if uploading `.doc`/`.docx` instead of `.pdf`
  - PDF repair uses PyMuPDF (`pip install -r admin_python/requirements.txt`)
- **Student Laptop**:
  - JDK 17+ (tested on OpenJDK 21.0.13 compiling with `--release 17`)
  - Apache Maven 3.9+ (needed only during build to fetch `org.apache.pdfbox:pdfbox` and `com.google.code.gson:gson` into `.m2`; runtime runs 100% offline!)

---

## 2. Build & Test Commands

### Admin (Python)
```powershell
cd "c:\Users\chara\Desktop\paper leak"
pip install -r admin_python/requirements.txt
python -m pytest admin_python/tests -v
```

### Student (Java / Maven)
> Build while connected to internet once to populate Maven Central dependencies (`pdfbox`, `gson`), then disconnect all internet before running exams.

```powershell
cd "c:\Users\chara\Desktop\paper leak\student_java"
mvn test
mvn package
```
This produces the standalone runnable shaded JAR: `student_java/target/student-app-1.0.0.jar`.

---

## 3. Setting Up Windows 10/11 Mobile Hotspot (NO Internet)

1. On the **Admin Laptop**, disconnect Ethernet and any upstream Wi-Fi internet (or enable Airplane Mode, then turn **Wi-Fi ON**).
2. Open **Settings → Network & internet → Mobile hotspot** (or run from an elevated command prompt if your Wi-Fi adapter supports Hosted Network / ICS-free local hotspot):
   - Turn **Mobile hotspot** **ON**.
   - Note the SSID, Network Password, and local gateway IP (typically `192.168.137.1` on Windows Mobile Hotspot).
   - Ensure the Admin laptop has **no internet uplink** (cellular/Ethernet disconnected).
3. On Windows Firewall (Admin Laptop), allow inbound TCP traffic on **port 5050** for Private/Public profiles:
   ```powershell
   New-NetFirewallRule -DisplayName "ExamSec Admin TCP 5050" -Direction Inbound -Protocol TCP -LocalPort 5050 -Action Allow
   ```
4. On the **Student Laptop**:
   - Unplug Ethernet, turn off Mobile Data / USB tethering, unplug any external USB webcam or USB keyboard.
   - Connect Wi-Fi ONLY to the Admin Laptop's Mobile Hotspot SSID.
   - Verify no internet works (browsers/ping fail).

---

## 4. Exact Run Order (Two Laptops)

### Step 1 — Start Admin App (Admin Laptop)
```powershell
cd "c:\Users\chara\Desktop\paper leak"
python admin_python/main.py
```
1. On first run, create your Administrator username and password (stored as salted PBKDF2-HMAC-SHA256 in `admin_python/data/admin_auth.json`). On subsequent runs, log in.
2. In Tab **2. Student Profiles & Live Status**, add student profiles (e.g., `STU001`, Name, Center `CTR-01`, 6-digit PIN `123456`, Allowed = Yes).
3. In Tab **1. Paper, Encryption & Distribution**:
   - Browse and select a `.pdf` (or `.doc`/`.docx` if LibreOffice is installed).
   - Set **Exam ID**, **Unlock Date/Time** (use **+2 min from now** for quick testing), and **Duration (minutes)**.
   - Select authorized student nodes and click **Encrypt Paper & Schedule Exam**.
   - The original PDF remains on disk. The Admin **5. Question Paper (Encrypted)** tab
     shows the source path, encrypted package path, and SHA-256 hashes.
   - Note/copy the grouped Base32 Exam Key (`XXXX-XXXX-...`) — it stays hidden on Admin until unlock time.
4. Confirm the top bar shows `Server: LISTENING (:5050)` and your local hotspot IP (e.g. `192.168.137.1`).

### Step 2 — Start Student Kiosk App (Student Laptop)
```powershell
cd "c:\Users\chara\Desktop\paper leak\student_java"
java -jar target/student-app-1.0.0.jar
```
1. Before showing the login form, the kiosk automatically checks **all hardware, network, and server connections**:
   - External webcam / camera (`ALLOW_INTERNAL_CAMERA`)
   - External USB HID keyboard
   - Internet probes (`8.8.8.8:53`, `1.1.1.1:443`, DNS `example.com`)
   - Network adapters (detects Wi-Fi even without internet via active interfaces and `netsh wlan show interfaces`)
   - Admin TCP Server reachability (`192.168.137.1:5050` by default)
2. Every `[FAILED]` and `[OK]` check is displayed with exact device/adapter/IP details. If the Admin laptop is reachable, you can proceed to login even if advisory Wi-Fi/internet warnings exist; during the session, the app only force-stops on Admin laptop disconnect, Admin `DESTROY`, file tamper, 3 wrong keys, or exam timeout.
3. Once connected to Admin, enter `Student ID` and 6-digit `Enrollment PIN`, then click **Login & Connect**.
4. Back on the **Admin App**, you can click **Send Encrypted Key to Connected Students** (before/at unlock) and **Send Encrypted Paper Package to Connected Students**.
5. Once the unlock countdown reaches `00:00:00` (and Admin releases the key), the Student Lobby shows the **Received Key** (masked with **Unhide/Hide** and **Copy Key** buttons). Click **Copy Key** → **Paste** into the verification box → **Decrypt & Open Paper**.
   - The encrypted `.enc` blob transfers in 64 KB chunks (key is NOT sent) and is stored exclusively in `%LOCALAPPDATA%\ExamSecStudent\private\` (`~/.local/share/ExamSecStudent/private/` on Linux) guarded by `TamperGuard`.
5. Wait until the synchronized **Unlock Countdown** reaches `00:00:00`.
   - Any manual **Request Key** before unlock time is rejected by `ContractEngine` and logged as `EARLY_REQUEST_BLOCKED` on the blockchain.
6. At unlock time, the server releases the wrapped key (`KEY_RESPONSE`), and the Student Kiosk prompts **Enter Exam Key (XXXX-XXXX-...)**.
7. Enter the key from Admin. The PDF decrypts strictly in RAM, verifies SHA-256 against the chain record, and opens with a live diagonal tiled watermark (`Student ID | Name | Exam ID | Timestamp`).
8. Use Tab **3. Blockchain Audit Viewer** on Admin to inspect every mined block and run **Verify Chain**.

---

## 5. Automated 2-Minute End-to-End Demo
Run the automated 2-minute demo (1 student, unlock +2 minutes, early request blocked, unlock-time release & decrypt, full chain verified):
```powershell
python docs/demo_e2e.py
```
For a fast 4-second test run:
```powershell
python docs/demo_e2e.py --unlock-seconds 4
```

---

## 6. Windows vs Linux Notes
- **Camera & Keyboard checks**:
  - Windows uses PowerShell `Get-PnpDevice` + `DEVPKEY_Device_Capabilities` (`Removable` flag).
  - Linux falls back to `lsusb` parsing (make sure `usbutils` is installed on Linux).
- **App-private storage**:
  - Windows: `%LOCALAPPDATA%\ExamSecStudent\private\`
  - Linux: `~/.local/share/ExamSecStudent/private/`

---

## 7. Known Limitations (Honest Disclosure)
1. **Physical screen photography**: No desktop application can prevent a person from photographing or filming the monitor with an external smartphone/camera if physical room invigilation is absent.
2. **USB & internal device classification depends on OS drivers**: Some laptops wire their built-in webcam or RGB keyboard over an internal USB/HID controller; driver descriptors (`Removable` bit, `ACPI\` vs `HID\VID_`, vendor strings) vary across OEMs. That is why `ALLOW_INTERNAL_CAMERA` is configurable in `config.json`.
3. **OS-level shortcut blocking in pure Java Swing**: Swing `KeyEventDispatcher` blocks in-app `ALT+F4`, `CTRL+C/P/S`, and `PrintScreen` best-effort, but Windows kernel-reserved sequences (`CTRL+ALT+DEL`, `WIN+L`, and OS-global `ALT+TAB` or hardware Snipping Tool hooks) cannot be suppressed completely without a native Windows Credential Provider / Kiosk Shell (`Assigned Access`) or kernel filter driver.
4. **Screen capture / HDMI splitter hardware**: An external hardware HDMI capture card connected inline on the display cable is invisible to Java unless detected via OS display topology policies.
5. **PIN storage for PBKDF2 challenge-response**: Because the protocol uses a fresh random server challenge (`PBKDF2(PIN, challenge)`), `profiles.json` on the Admin machine retains the 6-digit student enrollment PIN so the Admin server can derive the matching session key; the Admin machine itself must therefore remain physically secured and encrypted (e.g., BitLocker).
6. **Camera detection limits**: YOLO can miss a covered or partially visible
   phone, a phone below the camera angle, or a phone in poor lighting. False
   positives are possible. Tune `phone_confidence`,
   `phone_consecutive_frames`, `no_person_seconds`, and
   `multi_person_seconds` in `admin_python/config.json`.
7. **Malformed source PDFs**: Admin re-saves every selected PDF with PyMuPDF
   before encryption. If a PDF cannot be opened or repaired, export it again
   from the authoring application and re-upload it.
