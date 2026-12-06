"""Tkinter desktop GUI for the Exam Controller (Admin) application."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import time
import tkinter as tk
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, messagebox, simpledialog, ttk
from typing import Any

from blockchain import Blockchain, ChainTamperError
from contract_engine import ContractEngine
from crypto_utils import (
    encode_grouped_base32,
    encrypt_paper_bytes,
    secure_delete_file,
)
from profiles import (
    AdminAuthStore,
    ExamSession,
    ProfileStore,
    StudentProfile,
)
from server import AdminTCPServer, now_ms


def find_libreoffice_binary() -> str | None:
    """Locate LibreOffice soffice executable if installed on Windows or Linux."""
    for name in ("soffice", "soffice.exe", "libreoffice"):
        found = shutil.which(name)
        if found:
            return found
    win_candidates = [
        Path(r"C:\Program Files\LibreOffice\program\soffice.exe"),
        Path(r"C:\Program Files (x86)\LibreOffice\program\soffice.exe"),
    ]
    for candidate in win_candidates:
        if candidate.exists():
            return str(candidate)
    return None


def get_local_ipv4_addresses() -> list[str]:
    """Return local non-loopback IPv4 addresses for display on the Admin dashboard."""
    ips: list[str] = []
    try:
        hostname = socket.gethostname()
        for info in socket.getaddrinfo(hostname, None, socket.AF_INET):
            ip = str(info[4][0])
            if not ip.startswith("127.") and ip not in ips:
                ips.append(ip)
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.2)
        s.connect(("192.168.137.1", 5050))
        ip = s.getsockname()[0]
        if ip and not ip.startswith("127.") and ip not in ips:
            ips.insert(0, ip)
        s.close()
    except OSError:
        pass
    return ips or ["127.0.0.1"]


class ProfileDialog(tk.Toplevel):
    """Modal dialog to add or edit a student profile."""

    def __init__(self, parent: tk.Misc, title: str, existing: StudentProfile | None = None) -> None:
        super().__init__(parent)
        self.title(title)
        self.resizable(False, False)
        self.transient(parent)
        self.grab_set()
        self.result: StudentProfile | None = None
        self.is_edit = existing is not None

        frame = ttk.Frame(self, padding=16)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Student ID:").grid(row=0, column=0, sticky="w", pady=4)
        self.var_id = tk.StringVar(value=existing.student_id if existing else "")
        self.entry_id = ttk.Entry(frame, textvariable=self.var_id, width=28)
        self.entry_id.grid(row=0, column=1, pady=4, padx=(8, 0))
        if self.is_edit:
            self.entry_id.configure(state="disabled")

        ttk.Label(frame, text="Full Name:").grid(row=1, column=0, sticky="w", pady=4)
        self.var_name = tk.StringVar(value=existing.name if existing else "")
        ttk.Entry(frame, textvariable=self.var_name, width=28).grid(row=1, column=1, pady=4, padx=(8, 0))

        ttk.Label(frame, text="Center ID:").grid(row=2, column=0, sticky="w", pady=4)
        self.var_center = tk.StringVar(value=existing.center_id if existing else "CTR-01")
        ttk.Entry(frame, textvariable=self.var_center, width=28).grid(row=2, column=1, pady=4, padx=(8, 0))

        ttk.Label(frame, text="6-Digit PIN:").grid(row=3, column=0, sticky="w", pady=4)
        self.var_pin = tk.StringVar(value=existing.enrollment_pin if existing else "")
        ttk.Entry(frame, textvariable=self.var_pin, width=28).grid(row=3, column=1, pady=4, padx=(8, 0))

        self.var_allowed = tk.BooleanVar(value=existing.allowed if existing else True)
        ttk.Checkbutton(frame, text="Allowed to take exams", variable=self.var_allowed).grid(
            row=4, column=1, sticky="w", pady=6
        )

        btns = ttk.Frame(frame)
        btns.grid(row=5, column=0, columnspan=2, pady=(10, 0), sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Save", command=self._on_save).pack(side="right")

        self.bind("<Return>", lambda _e: self._on_save())
        self.bind("<Escape>", lambda _e: self.destroy())
        self.wait_visibility()
        self.focus_set()

    def _on_save(self) -> None:
        prof = StudentProfile(
            student_id=self.var_id.get().strip(),
            name=self.var_name.get().strip(),
            center_id=self.var_center.get().strip(),
            enrollment_pin=self.var_pin.get().strip(),
            allowed=bool(self.var_allowed.get()),
        )
        try:
            prof.validate()
        except ValueError as exc:
            messagebox.showerror("Invalid Profile", str(exc), parent=self)
            return
        self.result = prof
        self.destroy()


class AdminAppGUI:
    """Main Tkinter desktop controller for the Exam Paper Leakage Prevention system."""

    def __init__(
        self,
        root: tk.Tk,
        config: dict[str, Any],
        base_dir: Path,
        blockchain: Blockchain,
        profiles: ProfileStore,
        auth_store: AdminAuthStore,
    ) -> None:
        self.root = root
        self.config = config
        self.base_dir = base_dir
        self.blockchain = blockchain
        self.profiles = profiles
        self.auth_store = auth_store

        self.contract_engine = ContractEngine(self.blockchain, self.profiles)
        self.server = AdminTCPServer(
            host=str(config.get("server_host", "0.0.0.0")),
            port=int(config.get("server_port", 5050)),
            blockchain=self.blockchain,
            profiles=self.profiles,
            contract_engine=self.contract_engine,
            clock_skew_seconds=int(config.get("clock_skew_seconds", 30)),
            chunk_size_bytes=int(config.get("chunk_size_bytes", 65536)),
            kdf_iterations=int(config.get("kdf_iterations", 100_000)),
            allow_internal_camera=bool(config.get("ALLOW_INTERNAL_CAMERA", True)),
            max_wrong_attempts=int(config.get("max_wrong_attempts", 3)),
            on_update=self._request_ui_refresh,
        )

        self._ui_dirty = threading.Event()
        self._current_exam_key_b32: str = ""
        self._key_revealed = False
        self._selected_paper_path: Path | None = None
        self._last_timeout_logged_exam_id: str | None = None
        self._chain_valid_map: dict[int, bool] = {}

        self.root.title("Exam Controller Admin — Blockchain Paper Security")
        self.root.geometry("1240x800")
        self.root.minsize(1050, 700)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._configure_styles()
        self._build_login_view()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        available = style.theme_names()
        if "clam" in available:
            style.theme_use("clam")
        style.configure("BigTimer.TLabel", font=("Segoe UI", 22, "bold"), foreground="#0f4c81")
        style.configure("Header.TLabel", font=("Segoe UI", 14, "bold"))
        style.configure("StatusOK.TLabel", font=("Segoe UI", 10, "bold"), foreground="#137333")
        style.configure("StatusWarn.TLabel", font=("Segoe UI", 10, "bold"), foreground="#b06000")
        style.configure("StatusBad.TLabel", font=("Segoe UI", 10, "bold"), foreground="#c5221f")

    def _clear_root(self) -> None:
        for child in self.root.winfo_children():
            child.destroy()

    def _build_login_view(self) -> None:
        self._clear_root()
        outer = ttk.Frame(self.root, padding=40)
        outer.pack(expand=True, fill="both")

        card = ttk.LabelFrame(outer, text="Admin Authentication", padding=24)
        card.place(relx=0.5, rely=0.45, anchor="center")

        first_run = not self.auth_store.has_admin()
        title_txt = "First-Run Admin Setup" if first_run else "Exam Controller Login"
        ttk.Label(card, text=title_txt, style="Header.TLabel").grid(row=0, column=0, columnspan=2, pady=(0, 12))

        if first_run:
            ttk.Label(
                card,
                text="Create an administrator account (stored as salted PBKDF2-HMAC-SHA256).",
                foreground="#444",
            ).grid(row=1, column=0, columnspan=2, pady=(0, 12))

        ttk.Label(card, text="Username:").grid(row=2, column=0, sticky="w", pady=6)
        self.var_login_user = tk.StringVar(value="admin" if first_run else "")
        user_entry = ttk.Entry(card, textvariable=self.var_login_user, width=32)
        user_entry.grid(row=2, column=1, pady=6, padx=(10, 0))

        ttk.Label(card, text="Password:").grid(row=3, column=0, sticky="w", pady=6)
        self.var_login_pass = tk.StringVar()
        pass_entry = ttk.Entry(card, textvariable=self.var_login_pass, show="*", width=32)
        pass_entry.grid(row=3, column=1, pady=6, padx=(10, 0))

        self.var_login_confirm = tk.StringVar()
        if first_run:
            ttk.Label(card, text="Confirm Password:").grid(row=4, column=0, sticky="w", pady=6)
            ttk.Entry(card, textvariable=self.var_login_confirm, show="*", width=32).grid(
                row=4, column=1, pady=6, padx=(10, 0)
            )

        btn_label = "Create Admin & Enter" if first_run else "Login"
        submit_row = 5 if first_run else 4
        ttk.Button(
            card,
            text=btn_label,
            command=lambda: self._handle_login_submit(first_run),
        ).grid(row=submit_row, column=0, columnspan=2, pady=(14, 4), sticky="ew")

        pass_entry.bind("<Return>", lambda _e: self._handle_login_submit(first_run))
        user_entry.focus_set()

    def _handle_login_submit(self, first_run: bool) -> None:
        user = self.var_login_user.get().strip()
        pwd = self.var_login_pass.get()
        if first_run:
            confirm = self.var_login_confirm.get()
            if pwd != confirm:
                messagebox.showerror("Mismatch", "Passwords do not match.")
                return
            try:
                self.auth_store.create_or_update_admin(user, pwd)
            except ValueError as exc:
                messagebox.showerror("Invalid Credentials", str(exc))
                return
        else:
            if not self.auth_store.authenticate(user, pwd):
                messagebox.showerror("Authentication Failed", "Invalid admin username or password.")
                return

        self._logged_in_user = user
        self._build_dashboard()

    def _build_dashboard(self) -> None:
        self._clear_root()

        # Top Status Bar
        top_bar = ttk.Frame(self.root, padding=(12, 8))
        top_bar.pack(fill="x")

        ips = ", ".join(get_local_ipv4_addresses())
        self.lbl_server_info = ttk.Label(
            top_bar,
            text=f"Admin: {self._logged_in_user}   |   Local IP(s): {ips}   |   TCP Port: {self.server.port}",
            font=("Segoe UI", 10, "bold"),
        )
        self.lbl_server_info.pack(side="left")

        self.btn_server_toggle = ttk.Button(top_bar, text="Start TCP Server", command=self._toggle_server)
        self.btn_server_toggle.pack(side="right", padx=(6, 0))

        self.lbl_server_status = ttk.Label(top_bar, text="Server: STOPPED", style="StatusWarn.TLabel")
        self.lbl_server_status.pack(side="right", padx=12)

        # Countdown Banner
        banner = ttk.LabelFrame(self.root, text="Live Exam Clock & Countdown", padding=(12, 8))
        banner.pack(fill="x", padx=12, pady=(0, 8))

        self.lbl_countdown = ttk.Label(banner, text="No exam scheduled yet", style="BigTimer.TLabel")
        self.lbl_countdown.pack(side="left")

        self.lbl_exam_summary = ttk.Label(banner, text="Select paper, schedule exam, and start TCP server.")
        self.lbl_exam_summary.pack(side="right")

        # Main Tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", padx=12, pady=(0, 12))

        self.tab_exam = ttk.Frame(notebook, padding=10)
        self.tab_students = ttk.Frame(notebook, padding=10)
        self.tab_chain = ttk.Frame(notebook, padding=10)

        notebook.add(self.tab_exam, text="1. Paper, Encryption & Distribution")
        notebook.add(self.tab_students, text="2. Student Profiles & Live Status")
        notebook.add(self.tab_chain, text="3. Blockchain Audit Viewer")

        self._build_exam_tab()
        self._build_students_tab()
        self._build_chain_tab()

        # Start TCP server automatically on dashboard entry for smoother workflow
        self._start_server_safe()
        self._refresh_all_views()
        self._schedule_tick()

    def _build_exam_tab(self) -> None:
        left = ttk.Frame(self.tab_exam)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        right = ttk.Frame(self.tab_exam)
        right.pack(side="right", fill="both", expand=True, padx=(8, 0))

        # Step A: Paper upload & encryption
        sec_paper = ttk.LabelFrame(left, text="Paper Upload & AES-256-GCM Encryption", padding=12)
        sec_paper.pack(fill="x", pady=(0, 10))

        row_file = ttk.Frame(sec_paper)
        row_file.pack(fill="x", pady=4)
        self.var_paper_file = tk.StringVar(value="No file selected")
        ttk.Entry(row_file, textvariable=self.var_paper_file, state="readonly").pack(side="left", fill="x", expand=True)
        ttk.Button(row_file, text="Browse PDF / DOC / DOCX...", command=self._browse_paper).pack(
            side="right", padx=(8, 0)
        )

        # Schedule fields
        grid = ttk.Frame(sec_paper)
        grid.pack(fill="x", pady=8)

        ttk.Label(grid, text="Exam ID:").grid(row=0, column=0, sticky="w", pady=4)
        self.var_exam_id = tk.StringVar(value=f"EXAM-{datetime.now().strftime('%Y%m%d')}")
        ttk.Entry(grid, textvariable=self.var_exam_id, width=22).grid(row=0, column=1, sticky="w", padx=6)

        default_unlock = datetime.now() + timedelta(minutes=2)
        ttk.Label(grid, text="Unlock Date (YYYY-MM-DD):").grid(row=1, column=0, sticky="w", pady=4)
        self.var_unlock_date = tk.StringVar(value=default_unlock.strftime("%Y-%m-%d"))
        ttk.Entry(grid, textvariable=self.var_unlock_date, width=22).grid(row=1, column=1, sticky="w", padx=6)

        ttk.Label(grid, text="Unlock Time (HH:MM:SS):").grid(row=2, column=0, sticky="w", pady=4)
        self.var_unlock_time = tk.StringVar(value=default_unlock.strftime("%H:%M:%S"))
        ttk.Entry(grid, textvariable=self.var_unlock_time, width=22).grid(row=2, column=1, sticky="w", padx=6)
        ttk.Button(grid, text="+2 min from now", command=self._set_unlock_plus_2m).grid(row=2, column=2, padx=4)

        ttk.Label(grid, text="Duration (minutes):").grid(row=3, column=0, sticky="w", pady=4)
        self.var_duration = tk.StringVar(value="60")
        ttk.Entry(grid, textvariable=self.var_duration, width=22).grid(row=3, column=1, sticky="w", padx=6)

        ttk.Button(
            sec_paper,
            text="Encrypt Paper & Schedule Exam (Logs PAPER_ENCRYPTED)",
            command=self._encrypt_and_schedule,
        ).pack(fill="x", pady=(8, 4))

        # Hashes & Key Display
        sec_key = ttk.LabelFrame(left, text="Exam Key & Cryptographic Digests (Admin Only)", padding=12)
        sec_key.pack(fill="x", pady=(0, 10))

        self.var_orig_hash = tk.StringVar(value="Original File SHA-256: -")
        self.var_ct_hash = tk.StringVar(value="Ciphertext SHA-256: -")
        ttk.Label(sec_key, textvariable=self.var_orig_hash, wraplength=540, font=("Consolas", 9)).pack(anchor="w")
        ttk.Label(sec_key, textvariable=self.var_ct_hash, wraplength=540, font=("Consolas", 9)).pack(
            anchor="w", pady=(2, 8)
        )

        ttk.Label(sec_key, text="Exam Key (Base32 — NEVER sent before unlock time):", font=("Segoe UI", 9, "bold")).pack(
            anchor="w"
        )
        key_row = ttk.Frame(sec_key)
        key_row.pack(fill="x", pady=4)
        self.var_key_display = tk.StringVar(value="(not generated yet)")
        self.entry_key = ttk.Entry(key_row, textvariable=self.var_key_display, state="readonly", font=("Consolas", 10))
        self.entry_key.pack(side="left", fill="x", expand=True)
        ttk.Button(key_row, text="Show/Hide", command=self._toggle_key_visibility).pack(side="left", padx=4)
        ttk.Button(key_row, text="Copy Key", command=self._copy_exam_key).pack(side="left")

        # Right column: Authorized Nodes + Distribution + Revocation
        sec_nodes = ttk.LabelFrame(right, text="Authorized Student Nodes & Distribution", padding=12)
        sec_nodes.pack(fill="both", expand=True)

        ttk.Label(sec_nodes, text="Select Authorized Students (Ctrl+Click for multiple):").pack(anchor="w")
        self.list_auth_students = tk.Listbox(sec_nodes, selectmode="extended", height=8, exportselection=False)
        self.list_auth_students.pack(fill="x", pady=6)

        sel_btns = ttk.Frame(sec_nodes)
        sel_btns.pack(fill="x", pady=(0, 8))
        ttk.Button(sel_btns, text="Select All Allowed", command=self._select_all_allowed_students).pack(side="left")

        ttk.Button(
            sec_nodes,
            text="Distribute Encrypted Package to Connected Authorized Students",
            command=self._distribute_package_async,
        ).pack(fill="x", pady=4)

        ttk.Label(sec_nodes, text="Per-Student Delivery & Status:").pack(anchor="w", pady=(8, 2))
        cols = ("student_id", "status", "delivery")
        self.tree_delivery = ttk.Treeview(sec_nodes, columns=cols, show="headings", height=8)
        self.tree_delivery.heading("student_id", text="Student ID")
        self.tree_delivery.heading("status", text="Live Status")
        self.tree_delivery.heading("delivery", text="Delivery Status")
        self.tree_delivery.column("student_id", width=110)
        self.tree_delivery.column("status", width=130)
        self.tree_delivery.column("delivery", width=260)
        self.tree_delivery.pack(fill="both", expand=True)

        rev_row = ttk.Frame(sec_nodes)
        rev_row.pack(fill="x", pady=(8, 0))
        ttk.Button(rev_row, text="Revoke / Destroy Selected", command=self._destroy_selected_delivery).pack(
            side="left", expand=True, fill="x", padx=(0, 4)
        )
        ttk.Button(rev_row, text="Revoke / Destroy ALL", command=self._destroy_all).pack(
            side="right", expand=True, fill="x", padx=(4, 0)
        )

    def _build_students_tab(self) -> None:
        toolbar = ttk.Frame(self.tab_students)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(toolbar, text="Add Student", command=self._add_student).pack(side="left", padx=(0, 6))
        ttk.Button(toolbar, text="Edit Selected", command=self._edit_student).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Delete Selected", command=self._delete_student).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Revoke / Destroy Selected", command=self._destroy_selected_student_tab).pack(
            side="right"
        )

        cols = ("student_id", "name", "center_id", "pin", "allowed", "status", "delivery", "wrong_attempts", "ip")
        self.tree_students = ttk.Treeview(self.tab_students, columns=cols, show="headings")
        headers = [
            ("student_id", "Student ID", 100),
            ("name", "Name", 160),
            ("center_id", "Center ID", 100),
            ("pin", "PIN", 75),
            ("allowed", "Allowed", 70),
            ("status", "Live Status", 130),
            ("delivery", "Delivery", 180),
            ("wrong_attempts", "Wrong Keys", 85),
            ("ip", "Remote Addr", 130),
        ]
        for col, title, width in headers:
            self.tree_students.heading(col, text=title)
            self.tree_students.column(col, width=width)
        self.tree_students.pack(fill="both", expand=True)

    def _build_chain_tab(self) -> None:
        bar = ttk.Frame(self.tab_chain)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Verify Chain", command=self._verify_chain_click).pack(side="left")
        self.lbl_chain_health = ttk.Label(bar, text="Chain Status: Verified", style="StatusOK.TLabel")
        self.lbl_chain_health.pack(side="left", padx=12)

        cols = ("index", "timestamp", "event", "hash", "prev_hash", "valid")
        self.tree_chain = ttk.Treeview(self.tab_chain, columns=cols, show="headings", height=14)
        for col, title, w in [
            ("index", "#", 50),
            ("timestamp", "Timestamp (UTC)", 180),
            ("event", "Event", 180),
            ("hash", "Hash", 250),
            ("prev_hash", "Prev Hash", 250),
            ("valid", "Valid", 65),
        ]:
            self.tree_chain.heading(col, text=title)
            self.tree_chain.column(col, width=w)
        self.tree_chain.pack(fill="both", expand=True)
        self.tree_chain.bind("<<TreeviewSelect>>", self._on_block_selected)

        ttk.Label(self.tab_chain, text="Selected Block Details:").pack(anchor="w", pady=(8, 2))
        self.txt_block_detail = tk.Text(self.tab_chain, height=8, font=("Consolas", 9), state="disabled")
        self.txt_block_detail.pack(fill="x")

    # ---- Actions ----
    def _set_unlock_plus_2m(self) -> None:
        dt = datetime.now() + timedelta(minutes=2)
        self.var_unlock_date.set(dt.strftime("%Y-%m-%d"))
        self.var_unlock_time.set(dt.strftime("%H:%M:%S"))

    def _browse_paper(self) -> None:
        file_path = filedialog.askopenfilename(
            title="Select Exam Paper (PDF or DOC/DOCX)",
            filetypes=[("Supported Papers", "*.pdf *.doc *.docx"), ("PDF Files", "*.pdf"), ("Word Docs", "*.doc *.docx")],
        )
        if not file_path:
            return
        self._selected_paper_path = Path(file_path)
        self.var_paper_file.set(str(self._selected_paper_path))

    def _convert_doc_if_needed(self, source_path: Path) -> tuple[Path, bool]:
        """Return (pdf_path, is_temp_converted_pdf)."""
        suffix = source_path.suffix.lower()
        if suffix == ".pdf":
            return source_path, False
        if suffix in {".doc", ".docx"}:
            soffice = find_libreoffice_binary()
            if not soffice:
                raise RuntimeError(
                    "LibreOffice is not installed on this machine, so DOC/DOCX files cannot be converted to PDF. "
                    "Please upload a PDF file directly or install LibreOffice."
                )
            tmp_dir = Path(tempfile.mkdtemp(prefix="examsec_pdf_"))
            proc = subprocess.run(
                [soffice, "--headless", "--convert-to", "pdf", "--outdir", str(tmp_dir), str(source_path)],
                capture_output=True,
                text=True,
                timeout=60,
            )
            converted = tmp_dir / f"{source_path.stem}.pdf"
            if proc.returncode != 0 or not converted.exists():
                raise RuntimeError(f"LibreOffice conversion failed: {proc.stderr or proc.stdout}. Please provide a PDF.")
            return converted, True
        raise RuntimeError(f"Unsupported file format '{suffix}'. Please select a PDF or DOC/DOCX file.")

    def _encrypt_and_schedule(self) -> None:
        if self._selected_paper_path is None or not self._selected_paper_path.exists():
            messagebox.showerror("Missing Paper", "Please select an exam paper PDF (or DOC/DOCX) first.")
            return

        exam_id = self.var_exam_id.get().strip()
        if not exam_id:
            messagebox.showerror("Invalid Exam ID", "Exam ID cannot be empty.")
            return

        try:
            unlock_dt = datetime.strptime(
                f"{self.var_unlock_date.get().strip()} {self.var_unlock_time.get().strip()}",
                "%Y-%m-%d %H:%M:%S",
            )
            unlock_ms = int(unlock_dt.timestamp() * 1000)
        except ValueError:
            messagebox.showerror("Invalid Date/Time", "Use YYYY-MM-DD for date and HH:MM:SS for time.")
            return

        try:
            duration = int(self.var_duration.get().strip())
            if duration <= 0:
                raise ValueError()
        except ValueError:
            messagebox.showerror("Invalid Duration", "Duration must be a positive integer (minutes).")
            return

        selected_indices = self.list_auth_students.curselection()
        all_profiles = self.profiles.list_profiles()
        if not selected_indices:
            authorized_profiles = [p for p in all_profiles if p.allowed]
        else:
            authorized_profiles = [all_profiles[i] for i in selected_indices]
        if not authorized_profiles:
            messagebox.showerror("No Students", "Add and select at least one authorized student profile.")
            return

        try:
            pdf_path, is_temp_pdf = self._convert_doc_if_needed(self._selected_paper_path)
            plaintext = pdf_path.read_bytes()
        except Exception as exc:
            messagebox.showerror("Paper Load / Conversion Error", str(exc))
            return

        enc = encrypt_paper_bytes(plaintext)
        packages_dir = self.base_dir / str(self.config.get("packages_dir", "data/packages"))
        packages_dir.mkdir(parents=True, exist_ok=True)
        pkg_path = packages_dir / f"{exam_id}.enc"
        pkg_path.write_bytes(enc["package"])

        # Zeroize temporary plaintext buffer if bytearray/mutable; verify encrypted package exists
        if not pkg_path.exists() or pkg_path.stat().st_size != len(enc["package"]):
            messagebox.showerror("Encryption Error", "Failed to verify encrypted package on disk.")
            return

        auth_student_ids = [p.student_id for p in authorized_profiles]
        auth_center_ids = sorted({p.center_id for p in authorized_profiles})

        exam = ExamSession(
            exam_id=exam_id,
            unlock_timestamp_ms=unlock_ms,
            duration_minutes=duration,
            authorized_student_ids=auth_student_ids,
            authorized_center_ids=auth_center_ids,
            file_sha256=enc["file_sha256"],
            ciphertext_sha256=enc["ciphertext_sha256"],
            package_sha256=enc["package_sha256"],
            package_path=str(pkg_path),
            package_size=len(enc["package"]),
            exam_key=enc["key"],
        )

        self._current_exam_key_b32 = encode_grouped_base32(enc["key"])
        self._key_revealed = False
        self._update_key_display()
        self.var_orig_hash.set(f"Original File SHA-256: {enc['file_sha256']}")
        self.var_ct_hash.set(f"Ciphertext SHA-256:    {enc['ciphertext_sha256']}")

        self.blockchain.add_event(
            "PAPER_ENCRYPTED",
            {
                "exam_id": exam.exam_id,
                "file_sha256": exam.file_sha256,
                "ciphertext_sha256": exam.ciphertext_sha256,
                "package_sha256": exam.package_sha256,
                "unlock_timestamp_ms": exam.unlock_timestamp_ms,
                "unlock_time_local": unlock_dt.strftime("%Y-%m-%d %H:%M:%S"),
                "duration_minutes": duration,
                "authorized_center_ids": auth_center_ids,
                "authorized_student_ids": auth_student_ids,
            },
        )

        self.server.set_exam(exam)
        self._last_timeout_logged_exam_id = None

        # Always clean temporary LibreOffice PDF if created
        if is_temp_pdf:
            secure_delete_file(pdf_path)
            shutil.rmtree(pdf_path.parent, ignore_errors=True)

        # Confirmation dialog before securely deleting original plaintext paper
        confirm_delete = messagebox.askyesno(
            "Securely Delete Original Paper?",
            f"Encrypted package saved ({pkg_path.name}, {len(enc['package'])} bytes).\n\n"
            f"Do you confirm securely overwriting and deleting the original plaintext paper?\n"
            f"{self._selected_paper_path}",
        )
        if confirm_delete:
            try:
                secure_delete_file(self._selected_paper_path)
                self._selected_paper_path = None
                self.var_paper_file.set("(Original plaintext securely deleted)")
            except Exception as exc:
                messagebox.showwarning("Delete Warning", f"Could not delete original file: {exc}")

        self._refresh_all_views()

    def _update_key_display(self) -> None:
        if not self._current_exam_key_b32:
            self.var_key_display.set("(not generated yet)")
        elif self._key_revealed:
            self.var_key_display.set(self._current_exam_key_b32)
        else:
            groups = self._current_exam_key_b32.split("-")
            masked = "-".join([groups[0]] + ["****"] * (len(groups) - 2) + [groups[-1]]) if len(groups) > 2 else "****"
            self.var_key_display.set(masked)

    def _toggle_key_visibility(self) -> None:
        if not self._current_exam_key_b32:
            return
        self._key_revealed = not self._key_revealed
        self._update_key_display()

    def _copy_exam_key(self) -> None:
        if not self._current_exam_key_b32:
            messagebox.showinfo("No Key", "Encrypt a paper first to generate an exam key.")
            return
        self.root.clipboard_clear()
        self.root.clipboard_append(self._current_exam_key_b32)
        self.root.update()
        messagebox.showinfo("Key Copied", "Grouped Base32 exam key copied to clipboard.")

    def _select_all_allowed_students(self) -> None:
        self.list_auth_students.selection_clear(0, "end")
        for idx, prof in enumerate(self.profiles.list_profiles()):
            if prof.allowed:
                self.list_auth_students.selection_set(idx)

    def _distribute_package_async(self) -> None:
        exam = self.server.get_exam()
        if exam is None:
            messagebox.showerror("No Exam Scheduled", "Encrypt and schedule an exam first.")
            return

        def worker() -> None:
            results = self.server.distribute_package()
            summary = "\n".join(f"{sid}: {res}" for sid, res in results.items()) or "No students targeted."
            self.root.after(0, lambda: (self._refresh_all_views(), messagebox.showinfo("Distribution Complete", summary)))

        threading.Thread(target=worker, daemon=True).start()

    def _destroy_selected_delivery(self) -> None:
        sel = self.tree_delivery.selection()
        if not sel:
            messagebox.showinfo("Select Student", "Select a student row first.")
            return
        sid = self.tree_delivery.item(sel[0], "values")[0]
        self.server.destroy_student(str(sid), reason="Revoked by Admin")
        self._refresh_all_views()

    def _destroy_selected_student_tab(self) -> None:
        sel = self.tree_students.selection()
        if not sel:
            messagebox.showinfo("Select Student", "Select a student row first.")
            return
        sid = self.tree_students.item(sel[0], "values")[0]
        self.server.destroy_student(str(sid), reason="Revoked by Admin")
        self._refresh_all_views()

    def _destroy_all(self) -> None:
        if messagebox.askyesno("Confirm Revoke All", "Send DESTROY command to all active/connected students?"):
            self.server.destroy_all(reason="Revoked all by Admin")
            self._refresh_all_views()

    def _add_student(self) -> None:
        dlg = ProfileDialog(self.root, "Add Student Profile")
        self.root.wait_window(dlg)
        if dlg.result is not None:
            try:
                self.profiles.add_profile(dlg.result)
                self._refresh_all_views()
            except ValueError as exc:
                messagebox.showerror("Add Failed", str(exc))

    def _edit_student(self) -> None:
        sel = self.tree_students.selection()
        if not sel:
            messagebox.showinfo("Select Student", "Select a student to edit.")
            return
        sid = str(self.tree_students.item(sel[0], "values")[0])
        existing = self.profiles.get_profile(sid)
        if existing is None:
            return
        dlg = ProfileDialog(self.root, f"Edit Student {sid}", existing=existing)
        self.root.wait_window(dlg)
        if dlg.result is not None:
            self.profiles.update_profile(dlg.result)
            self._refresh_all_views()

    def _delete_student(self) -> None:
        sel = self.tree_students.selection()
        if not sel:
            return
        sid = str(self.tree_students.item(sel[0], "values")[0])
        if messagebox.askyesno("Delete Profile", f"Delete student profile '{sid}'?"):
            self.profiles.delete_profile(sid)
            self._refresh_all_views()

    def _verify_chain_click(self) -> None:
        ok, results = self.blockchain.verify_chain()
        self._chain_valid_map = {r.index: r.valid for r in results}
        self._refresh_chain_view()
        if ok:
            self.lbl_chain_health.configure(text=f"Chain Status: VALID ({len(results)} blocks ✓)", style="StatusOK.TLabel")
            messagebox.showinfo("Chain Valid", f"All {len(results)} blocks verified successfully (hash + PoW + linkage).")
        else:
            bad = [f"Block #{r.index}: {r.reason}" for r in results if not r.valid]
            self.lbl_chain_health.configure(text="Chain Status: TAMPERED ✗", style="StatusBad.TLabel")
            messagebox.showerror("Chain Integrity Failed", "\n".join(bad))

    def _on_block_selected(self, _event: Any) -> None:
        sel = self.tree_chain.selection()
        if not sel:
            return
        idx = int(self.tree_chain.item(sel[0], "values")[0])
        blocks = self.blockchain.get_blocks()
        if 0 <= idx < len(blocks):
            b = blocks[idx]
            self.txt_block_detail.configure(state="normal")
            self.txt_block_detail.delete("1.0", "end")
            self.txt_block_detail.insert("1.0", json.dumps(b.to_dict(), indent=2))
            self.txt_block_detail.configure(state="disabled")

    # ---- Server & Refresh Loop ----
    def _start_server_safe(self) -> None:
        try:
            port = self.server.start()
            ips = ", ".join(get_local_ipv4_addresses())
            self.lbl_server_info.configure(
                text=f"Admin: {self._logged_in_user}   |   Local IP(s): {ips}   |   TCP Port: {port}"
            )
            self.lbl_server_status.configure(text=f"Server: LISTENING (:{port})", style="StatusOK.TLabel")
            self.btn_server_toggle.configure(text="Stop TCP Server")
        except OSError as exc:
            self.lbl_server_status.configure(text="Server: ERROR", style="StatusBad.TLabel")
            messagebox.showerror("Server Error", f"Failed to start TCP server: {exc}")

    def _toggle_server(self) -> None:
        if self.server.is_running():
            self.server.stop()
            self.lbl_server_status.configure(text="Server: STOPPED", style="StatusWarn.TLabel")
            self.btn_server_toggle.configure(text="Start TCP Server")
        else:
            self._start_server_safe()

    def _request_ui_refresh(self) -> None:
        self._ui_dirty.set()

    def _schedule_tick(self) -> None:
        self._update_countdown()
        if self._ui_dirty.is_set():
            self._ui_dirty.clear()
            self._refresh_all_views()
        self.root.after(500, self._schedule_tick)

    def _update_countdown(self) -> None:
        exam = self.server.get_exam()
        if exam is None:
            self.lbl_countdown.configure(text="No exam scheduled")
            return
        cur = now_ms()
        if cur < exam.unlock_timestamp_ms:
            rem_sec = (exam.unlock_timestamp_ms - cur + 999) // 1000
            h, rem = divmod(rem_sec, 3600)
            m, s = divmod(rem, 60)
            self.lbl_countdown.configure(
                text=f"UNLOCK IN: {h:02d}:{m:02d}:{s:02d}",
                foreground="#0f4c81",
            )
            self.lbl_exam_summary.configure(
                text=f"Exam: {exam.exam_id}  |  Duration: {exam.duration_minutes}m  |  Key HELD on server"
            )
        elif cur < exam.end_timestamp_ms:
            rem_sec = (exam.end_timestamp_ms - cur + 999) // 1000
            h, rem = divmod(rem_sec, 3600)
            m, s = divmod(rem, 60)
            self.lbl_countdown.configure(
                text=f"EXAM ACTIVE — REMAINING: {h:02d}:{m:02d}:{s:02d}",
                foreground="#137333",
            )
            self.lbl_exam_summary.configure(
                text=f"Exam: {exam.exam_id}  |  Unlock reached (Contract Engine releasing key on request)"
            )
        else:
            self.lbl_countdown.configure(text="EXAM ENDED (00:00:00)", foreground="#c5221f")
            self.lbl_exam_summary.configure(text=f"Exam: {exam.exam_id}  |  Window closed")
            if self._last_timeout_logged_exam_id != exam.exam_id:
                self._last_timeout_logged_exam_id = exam.exam_id
                self.blockchain.add_event(
                    "EXAM_TIMEOUT",
                    {"exam_id": exam.exam_id, "reason": "Server exam duration elapsed"},
                )
                self._refresh_chain_view()

    def _refresh_all_views(self) -> None:
        snapshot = self.profiles.snapshot()

        # Refresh authorized student selector listbox preserving selection
        prev_selected = {self.list_auth_students.get(i).split(" | ")[0] for i in self.list_auth_students.curselection()}
        self.list_auth_students.delete(0, "end")
        for idx, (prof, _) in enumerate(snapshot):
            label = f"{prof.student_id} | {prof.name} ({prof.center_id}) {'[ALLOWED]' if prof.allowed else '[BLOCKED]'}"
            self.list_auth_students.insert("end", label)
            if prof.student_id in prev_selected or (not prev_selected and prof.allowed):
                self.list_auth_students.selection_set(idx)

        # Refresh delivery tree
        for item in self.tree_delivery.get_children():
            self.tree_delivery.delete(item)
        for prof, live in snapshot:
            self.tree_delivery.insert("", "end", values=(prof.student_id, live.status, live.delivery_status))

        # Refresh student table
        for item in self.tree_students.get_children():
            self.tree_students.delete(item)
        for prof, live in snapshot:
            self.tree_students.insert(
                "",
                "end",
                values=(
                    prof.student_id,
                    prof.name,
                    prof.center_id,
                    prof.enrollment_pin,
                    "Yes" if prof.allowed else "No",
                    live.status,
                    live.delivery_status,
                    live.wrong_attempts,
                    live.remote_addr or "-",
                ),
            )

        self._refresh_chain_view()

    def _refresh_chain_view(self) -> None:
        ok, results = self.blockchain.verify_chain()
        self._chain_valid_map = {r.index: r.valid for r in results}
        self.lbl_chain_health.configure(
            text=f"Chain Status: {'VALID ✓' if ok else 'BROKEN ✗'} ({len(results)} blocks)",
            style="StatusOK.TLabel" if ok else "StatusBad.TLabel",
        )

        for item in self.tree_chain.get_children():
            self.tree_chain.delete(item)
        for block in self.blockchain.get_blocks():
            mark = "✓" if self._chain_valid_map.get(block.index, False) else "✗"
            self.tree_chain.insert(
                "",
                "end",
                values=(
                    block.index,
                    block.timestamp,
                    block.event_type,
                    block.hash[:20] + "...",
                    block.previous_hash[:20] + "...",
                    mark,
                ),
            )

    def _on_close(self) -> None:
        self.server.stop()
        self.root.destroy()
