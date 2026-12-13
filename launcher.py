"""Start the single-laptop local demo: Admin, CameraHub, and two student windows."""

from __future__ import annotations

import subprocess
import sys
import time
import os
from pathlib import Path


ROOT = Path(__file__).resolve().parent


def main() -> int:
    env = os.environ.copy()
    desktop = Path.home() / "Desktop"
    repaired_pdfs = sorted(
        desktop.glob("*repaired.pdf"),
        key=lambda path: path.stat().st_mtime,
        reverse=True,
    )
    if repaired_pdfs:
        env["EXAMSEC_DEMO_PAPER"] = str(repaired_pdfs[0])

    admin = subprocess.Popen(
        [sys.executable, str(ROOT / "admin_python" / "main.py")],
        cwd=ROOT,
        env=env,
    )
    time.sleep(1.5)
    camera = subprocess.Popen(
        [
            sys.executable,
            str(ROOT / "admin_python" / "camera_hub.py"),
            "--config",
            str(ROOT / "admin_python" / "config.json"),
            "--preview",
        ],
        cwd=ROOT,
    )
    time.sleep(1.5)
    jar = ROOT / "student_java" / "target" / "student-app-1.0.0.jar"
    if not jar.exists():
        print(f"Missing student jar: {jar}")
        return 2
    students = [
        subprocess.Popen(
            [
                "java",
                "-jar",
                str(jar),
                "--student-id",
                "001",
                "--node",
                "CTR-01",
                "--window-title",
                "Student 001 | CTR-01",
                "--window-pos",
                "0,0",
                "--pin",
                "123456",
            ],
            cwd=ROOT,
        ),
        subprocess.Popen(
            [
                "java",
                "-jar",
                str(jar),
                "--student-id",
                "002",
                "--node",
                "CTR-02",
                "--window-title",
                "Student 002 | CTR-02",
                "--window-pos",
                "960,0",
                "--pin",
                "123456",
            ],
            cwd=ROOT,
        ),
    ]
    try:
        for process in [admin, camera, *students]:
            process.wait()
    except KeyboardInterrupt:
        for process in [admin, camera, *students]:
            process.terminate()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
