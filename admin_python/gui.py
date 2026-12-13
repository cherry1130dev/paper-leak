"""Enhanced Tkinter desktop GUI for the Exam Controller (Admin) application."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import threading
import tkinter as tk
from datetime import datetime, timedelta
from pathlib import Path
from tkinter import filedialog, messagebox, ttk
from typing import Any

from blockchain import Blockchain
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
    STATUS_LOCKED_OUT,
    STATUS_OFFLINE,
    STATUS_PAPER_RECEIVED,
    STATUS_PRECHECK_PASSED,
    STATUS_TAMPERED,
    STATUS_EXAM_CLOSED_PHONE,
    STATUS_TERMINATED_PHONE,
    STATUS_COMPLETED,
    STATUS_UNLOCKED,
    StudentProfile,
)
from nodes import ALERT, NodeRegistry
from server import AdminTCPServer, now_ms


def repair_pdf_bytes(pdf_bytes: bytes) -> bytes:
    """Open and re-save a PDF to remove malformed cross-reference/page-tree data."""
    try:
        import pymupdf
    except ImportError as exc:
        raise RuntimeError("PyMuPDF is not installed. Run pip install -r admin_python/requirements.txt.") from exc

    document = pymupdf.open(stream=pdf_bytes, filetype="pdf")
    try:
        if document.page_count < 1:
            raise RuntimeError("The selected PDF contains no pages.")
        repaired = pymupdf.open()
        try:
            repaired.insert_pdf(document)
            output = repaired.tobytes(
                garbage=4,
                deflate=True,
                clean=True,
            )
        finally:
            repaired.close()
        return output
    finally:
        document.close()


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

        frame = ttk.Frame(self, padding=18)
        frame.grid(row=0, column=0, sticky="nsew")

        ttk.Label(frame, text="Student ID:").grid(row=0, column=0, sticky="w", pady=5)
        self.var_id = tk.StringVar(value=existing.student_id if existing else "")
        self.entry_id = ttk.Entry(frame, textvariable=self.var_id, width=28)
        self.entry_id.grid(row=0, column=1, pady=5, padx=(10, 0))
        if self.is_edit:
            self.entry_id.configure(state="disabled")

        ttk.Label(frame, text="Full Name:").grid(row=1, column=0, sticky="w", pady=5)
        self.var_name = tk.StringVar(value=existing.name if existing else "")
        ttk.Entry(frame, textvariable=self.var_name, width=28).grid(row=1, column=1, pady=5, padx=(10, 0))

        ttk.Label(frame, text="Center ID:").grid(row=2, column=0, sticky="w", pady=5)
        self.var_center = tk.StringVar(value=existing.center_id if existing else "CTR-01")
        ttk.Entry(frame, textvariable=self.var_center, width=28).grid(row=2, column=1, pady=5, padx=(10, 0))

        ttk.Label(frame, text="6-Digit PIN:").grid(row=3, column=0, sticky="w", pady=5)
        self.var_pin = tk.StringVar(value=existing.enrollment_pin if existing else "")
        ttk.Entry(frame, textvariable=self.var_pin, width=28).grid(row=3, column=1, pady=5, padx=(10, 0))

        self.var_allowed = tk.BooleanVar(value=existing.allowed if existing else True)
        ttk.Checkbutton(frame, text="Allowed to take exams", variable=self.var_allowed).grid(
            row=4, column=1, sticky="w", pady=8
        )

        btns = ttk.Frame(frame)
        btns.grid(row=5, column=0, columnspan=2, pady=(12, 0), sticky="e")
        ttk.Button(btns, text="Cancel", command=self.destroy).pack(side="right", padx=(6, 0))
        ttk.Button(btns, text="Save", style="Accent.TButton", command=self._on_save).pack(side="right")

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
    """Modern Tkinter desktop controller for the Exam Paper Leakage Prevention system."""

    def __init__(
        self,
        root: tk.Tk,
        config: dict[str, Any],
        base_dir: Path,
        blockchain: Blockchain,
        profiles: ProfileStore,
        auth_store: AdminAuthStore,
        initial_paper_path: str | None = None,
    ) -> None:
        self.root = root
        self.config = config
        self.base_dir = base_dir
        self.blockchain = blockchain
        self.profiles = profiles
        self.auth_store = auth_store
        self.node_registry = NodeRegistry(
            base_dir / str(config.get("nodes_file", "data/nodes.json")),
            blockchain,
            profiles,
        )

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
            node_registry=self.node_registry,
        )

        self._ui_dirty = threading.Event()
        self._current_exam_key_b32: str = ""
        self._key_revealed = False
        self._selected_paper_path: Path | None = None
        if initial_paper_path:
            candidate = Path(initial_paper_path)
            if candidate.is_file():
                self._selected_paper_path = candidate
        self._encrypted_paper_info: dict[str, str] = {}
        self._last_timeout_logged_exam_id: str | None = None
        self._chain_valid_map: dict[int, bool] = {}
        self._alert_popup_shown: set[str] = set()

        self.root.title("Exam Controller Admin — Blockchain Paper Security")
        self.root.geometry("1280x840")
        self.root.minsize(1100, 720)
        self.root.configure(bg="#f1f5f9")
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

        self._configure_styles()
        self._build_login_view()

    def _configure_styles(self) -> None:
        style = ttk.Style(self.root)
        if "clam" in style.theme_names():
            style.theme_use("clam")

        style.configure(".", font=("Segoe UI", 10), background="#f1f5f9")
        style.configure("TFrame", background="#f1f5f9")
        style.configure("Card.TFrame", background="#ffffff")
        style.configure("TLabelframe", background="#ffffff", relief="solid", borderwidth=1)
        style.configure("TLabelframe.Label", background="#ffffff", foreground="#0f2942", font=("Segoe UI", 10, "bold"))
        style.configure("TLabel", background="#ffffff", foreground="#1e293b")
        style.configure("PageBg.TLabel", background="#f1f5f9", foreground="#1e293b")
        style.configure("BigTimer.TLabel", background="#ffffff", font=("Consolas", 24, "bold"), foreground="#0f4c81")
        style.configure("Header.TLabel", background="#ffffff", font=("Segoe UI", 15, "bold"), foreground="#0f2942")
        style.configure("StatusOK.TLabel", background="#dcfce7", foreground="#166534", font=("Segoe UI", 9, "bold"), padding=(8, 4))
        style.configure("StatusWarn.TLabel", background="#fef3c7", foreground="#92400e", font=("Segoe UI", 9, "bold"), padding=(8, 4))
        style.configure("StatusBad.TLabel", background="#fee2e2", foreground="#991b1b", font=("Segoe UI", 9, "bold"), padding=(8, 4))

        style.configure("Accent.TButton", background="#0f4c81", foreground="#ffffff", font=("Segoe UI", 10, "bold"), padding=(10, 6))
        style.map("Accent.TButton", background=[("active", "#155e9e")])
        style.configure("Success.TButton", background="#15803d", foreground="#ffffff", font=("Segoe UI", 10, "bold"), padding=(10, 6))
        style.map("Success.TButton", background=[("active", "#166534")])
        style.configure("Danger.TButton", background="#b91c1c", foreground="#ffffff", font=("Segoe UI", 10, "bold"), padding=(10, 6))
        style.map("Danger.TButton", background=[("active", "#991b1b")])

        style.configure("Treeview", rowheight=26, font=("Segoe UI", 9), fieldbackground="#ffffff")
        style.configure("Treeview.Heading", font=("Segoe UI", 9, "bold"), background="#e2e8f0", foreground="#0f2942")
        style.configure("TNotebook", background="#f1f5f9")
        style.configure("TNotebook.Tab", font=("Segoe UI", 10, "bold"), padding=(14, 7))

    def _clear_root(self) -> None:
        for child in self.root.winfo_children():
            child.destroy()

    def _build_login_view(self) -> None:
        self._clear_root()
        outer = tk.Frame(self.root, bg="#0f2942")
        outer.pack(expand=True, fill="both")

        card = ttk.Frame(outer, style="Card.TFrame", padding=32)
        card.place(relx=0.5, rely=0.48, anchor="center")

        first_run = not self.auth_store.has_admin()
        title_txt = "First-Run Admin Account Setup" if first_run else "Exam Controller Admin Login"
        ttk.Label(card, text=title_txt, style="Header.TLabel").grid(row=0, column=0, columnspan=2, pady=(0, 6))
        ttk.Label(
            card,
            text="Blockchain-Protected Question Paper Distribution System",
            foreground="#64748b",
        ).grid(row=1, column=0, columnspan=2, pady=(0, 16))

        ttk.Label(card, text="Username:").grid(row=2, column=0, sticky="w", pady=6)
        self.var_login_user = tk.StringVar(value="admin" if first_run else "")
        user_entry = ttk.Entry(card, textvariable=self.var_login_user, width=32)
        user_entry.grid(row=2, column=1, pady=6, padx=(12, 0))

        ttk.Label(card, text="Password:").grid(row=3, column=0, sticky="w", pady=6)
        self.var_login_pass = tk.StringVar()
        pass_entry = ttk.Entry(card, textvariable=self.var_login_pass, show="*", width=32)
        pass_entry.grid(row=3, column=1, pady=6, padx=(12, 0))

        self.var_login_confirm = tk.StringVar()
        if first_run:
            ttk.Label(card, text="Confirm Password:").grid(row=4, column=0, sticky="w", pady=6)
            ttk.Entry(card, textvariable=self.var_login_confirm, show="*", width=32).grid(
                row=4, column=1, pady=6, padx=(12, 0)
            )

        btn_label = "Create Admin & Open Dashboard" if first_run else "Login to Dashboard"
        submit_row = 5 if first_run else 4
        ttk.Button(
            card,
            text=btn_label,
            style="Accent.TButton",
            command=lambda: self._handle_login_submit(first_run),
        ).grid(row=submit_row, column=0, columnspan=2, pady=(16, 4), sticky="ew")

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

        # Top Navy Header Bar
        top_bar = tk.Frame(self.root, bg="#0f2942", padx=16, pady=10)
        top_bar.pack(fill="x")

        ips = (
            "127.0.0.1"
            if str(self.config.get("mode", "LOCAL_DEMO")).upper() == "LOCAL_DEMO"
            else ", ".join(get_local_ipv4_addresses())
        )
        self.lbl_server_info = tk.Label(
            top_bar,
            text=f"Exam Controller ({self._logged_in_user})   |   Admin IP(s): {ips}   |   TCP Port: {self.server.port}",
            bg="#0f2942",
            fg="#ffffff",
            font=("Segoe UI", 11, "bold"),
        )
        self.lbl_server_info.pack(side="left")

        ttk.Button(top_bar, text="Copy IP", command=self._copy_admin_ip).pack(side="left", padx=12)

        self.btn_server_toggle = ttk.Button(top_bar, text="Start TCP Server", command=self._toggle_server)
        self.btn_server_toggle.pack(side="right", padx=(8, 0))

        self.lbl_server_status = ttk.Label(top_bar, text="Server: STOPPED", style="StatusWarn.TLabel")
        self.lbl_server_status.pack(side="right", padx=8)

        # Countdown Hero Banner
        banner = ttk.LabelFrame(self.root, text="Live Exam Clock & Countdown", padding=(14, 10))
        banner.pack(fill="x", padx=14, pady=(10, 8))

        self.lbl_countdown = ttk.Label(banner, text="No exam scheduled yet", style="BigTimer.TLabel")
        self.lbl_countdown.pack(side="left")

        self.lbl_exam_summary = ttk.Label(
            banner,
            text="Step 1: Select paper & schedule -> Step 2: Send Encrypted Key -> Step 3: Distribute Paper.",
            foreground="#475569",
            font=("Segoe UI", 10),
        )
        self.lbl_exam_summary.pack(side="right")

        # Main Tabs
        notebook = ttk.Notebook(self.root)
        notebook.pack(expand=True, fill="both", padx=14, pady=(0, 14))

        self.tab_exam = ttk.Frame(notebook, padding=12)
        self.tab_students = ttk.Frame(notebook, padding=12)
        self.tab_chain = ttk.Frame(notebook, padding=12)
        self.tab_nodes = ttk.Frame(notebook, padding=12)
        self.tab_paper = ttk.Frame(notebook, padding=12)

        notebook.add(self.tab_exam, text="1. Paper, Key & Distribution")
        notebook.add(self.tab_students, text="2. Student Profiles & Live Status")
        notebook.add(self.tab_chain, text="3. Blockchain Audit Viewer")
        notebook.add(self.tab_nodes, text="4. Exam Center Nodes (Live)")
        notebook.add(self.tab_paper, text="5. Question Paper (Encrypted)")

        self._build_exam_tab()
        self._build_students_tab()
        self._build_chain_tab()
        self._build_nodes_tab()
        self._build_paper_tab()

        self._start_server_safe()
        self._refresh_all_views()
        self._schedule_tick()

    def _build_exam_tab(self) -> None:
        left = ttk.Frame(self.tab_exam)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))

        right = ttk.Frame(self.tab_exam)
        right.pack(side="right", fill="both", expand=True, padx=(8, 0))

        # Step 1: Paper upload & schedule
        sec_paper = ttk.LabelFrame(left, text="Step 1 — Paper Upload & AES-256-GCM Encryption", padding=12)
        sec_paper.pack(fill="x", pady=(0, 10))

        row_file = ttk.Frame(sec_paper, style="Card.TFrame")
        row_file.pack(fill="x", pady=4)
        self.var_paper_file = tk.StringVar(
            value=str(self._selected_paper_path) if self._selected_paper_path else "No file selected"
        )
        ttk.Entry(row_file, textvariable=self.var_paper_file, state="readonly").pack(side="left", fill="x", expand=True)
        ttk.Button(row_file, text="Browse PDF / DOC / DOCX...", command=self._browse_paper).pack(
            side="right", padx=(8, 0)
        )

        grid = ttk.Frame(sec_paper, style="Card.TFrame")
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

        preset_row = ttk.Frame(grid, style="Card.TFrame")
        preset_row.grid(row=2, column=2, padx=4, sticky="w")
        ttk.Button(preset_row, text="+10 sec", command=lambda: self._set_unlock_offset(10)).pack(side="left", padx=2)
        ttk.Button(preset_row, text="+2 min", command=lambda: self._set_unlock_offset(120)).pack(side="left", padx=2)

        ttk.Label(grid, text="Duration (minutes):").grid(row=3, column=0, sticky="w", pady=4)
        self.var_duration = tk.StringVar(value="60")
        ttk.Entry(grid, textvariable=self.var_duration, width=22).grid(row=3, column=1, sticky="w", padx=6)

        ttk.Button(
            sec_paper,
            text="Encrypt Paper & Schedule Exam (Logs PAPER_ENCRYPTED)",
            style="Accent.TButton",
            command=self._encrypt_and_schedule,
        ).pack(fill="x", pady=(8, 2))

        # Step 2: Key handling & Send Encrypted Key
        sec_key = ttk.LabelFrame(left, text="Step 2 — Exam Key & Digests", padding=12)
        sec_key.pack(fill="x", pady=(0, 10))

        self.var_orig_hash = tk.StringVar(value="Original File SHA-256: -")
        self.var_ct_hash = tk.StringVar(value="Ciphertext SHA-256: -")
        ttk.Label(sec_key, textvariable=self.var_orig_hash, wraplength=540, font=("Consolas", 9)).pack(anchor="w")
        ttk.Label(sec_key, textvariable=self.var_ct_hash, wraplength=540, font=("Consolas", 9)).pack(
            anchor="w", pady=(2, 8)
        )

        ttk.Label(sec_key, text="Exam Key (Grouped Base32 — Masked by Default):", font=("Segoe UI", 9, "bold")).pack(
            anchor="w"
        )
        key_row = ttk.Frame(sec_key, style="Card.TFrame")
        key_row.pack(fill="x", pady=6)
        self.var_key_display = tk.StringVar(value="(not generated yet)")
        self.entry_key = ttk.Entry(key_row, textvariable=self.var_key_display, state="readonly", font=("Consolas", 10))
        self.entry_key.pack(side="left", fill="x", expand=True)
        self.btn_toggle_key = ttk.Button(key_row, text="Unhide", command=self._toggle_key_visibility)
        self.btn_toggle_key.pack(side="left", padx=4)
        ttk.Button(key_row, text="Copy Key", command=self._copy_exam_key).pack(side="left")

        ttk.Button(
            sec_key,
            text="Send Encrypted Key to Connected Students (Before / At Unlock)",
            style="Success.TButton",
            command=self._send_encrypted_key_async,
        ).pack(fill="x", pady=(6, 0))

        # Step 3: Authorized Nodes + Distribution + Revocation
        sec_nodes = ttk.LabelFrame(right, text="Step 3 — Authorized Nodes, Paper Distribution & Revocation", padding=12)
        sec_nodes.pack(fill="both", expand=True)

        ttk.Label(sec_nodes, text="Authorized Students (Ctrl+Click to select):").pack(anchor="w")
        self.list_auth_students = tk.Listbox(sec_nodes, selectmode="extended", height=7, exportselection=False, font=("Segoe UI", 9))
        self.list_auth_students.pack(fill="x", pady=6)

        sel_btns = ttk.Frame(sec_nodes, style="Card.TFrame")
        sel_btns.pack(fill="x", pady=(0, 6))
        ttk.Button(sel_btns, text="Select All Allowed", command=self._select_all_allowed_students).pack(side="left")

        ttk.Button(
            sec_nodes,
            text="Send Encrypted Paper Package to Connected Students",
            style="Accent.TButton",
            command=self._distribute_package_async,
        ).pack(fill="x", pady=4)

        ttk.Label(sec_nodes, text="Per-Student Live Status & Delivery:").pack(anchor="w", pady=(8, 2))
        cols = ("student_id", "status", "delivery")
        self.tree_delivery = ttk.Treeview(sec_nodes, columns=cols, show="headings", height=8)
        self.tree_delivery.heading("student_id", text="Student ID")
        self.tree_delivery.heading("status", text="Live Status")
        self.tree_delivery.heading("delivery", text="Delivery Status")
        self.tree_delivery.column("student_id", width=110)
        self.tree_delivery.column("status", width=130)
        self.tree_delivery.column("delivery", width=260)
        self._apply_tree_tags(self.tree_delivery)
        self.tree_delivery.pack(fill="both", expand=True)

        rev_row = ttk.Frame(sec_nodes, style="Card.TFrame")
        rev_row.pack(fill="x", pady=(8, 0))
        ttk.Button(rev_row, text="Revoke / Destroy Selected", style="Danger.TButton", command=self._destroy_selected_delivery).pack(
            side="left", expand=True, fill="x", padx=(0, 4)
        )
        ttk.Button(rev_row, text="Revoke / Destroy ALL", style="Danger.TButton", command=self._destroy_all).pack(
            side="right", expand=True, fill="x", padx=(4, 0)
        )

    def _build_students_tab(self) -> None:
        toolbar = ttk.Frame(self.tab_students)
        toolbar.pack(fill="x", pady=(0, 8))
        ttk.Button(toolbar, text="+ Add Student", style="Accent.TButton", command=self._add_student).pack(side="left", padx=(0, 6))
        ttk.Button(toolbar, text="Edit Selected", command=self._edit_student).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Delete Selected", command=self._delete_student).pack(side="left", padx=6)
        ttk.Button(toolbar, text="Revoke / Destroy Selected", style="Danger.TButton", command=self._destroy_selected_student_tab).pack(
            side="right"
        )

        cols = (
            "student_id",
            "name",
            "center_id",
            "pin",
            "allowed",
            "status",
            "camera",
            "delivery",
            "wrong_attempts",
            "ip",
        )
        self.tree_students = ttk.Treeview(self.tab_students, columns=cols, show="headings")
        headers = [
            ("student_id", "Student ID", 100),
            ("name", "Name", 160),
            ("center_id", "Center ID", 100),
            ("pin", "PIN", 75),
            ("allowed", "Allowed", 70),
            ("status", "Live Status", 130),
            ("camera", "Camera", 110),
            ("delivery", "Delivery", 190),
            ("wrong_attempts", "Wrong Keys", 85),
            ("ip", "Remote Addr", 130),
        ]
        for col, title, width in headers:
            self.tree_students.heading(col, text=title)
            self.tree_students.column(col, width=width)
        self._apply_tree_tags(self.tree_students)
        self.tree_students.pack(fill="both", expand=True)

    def _build_chain_tab(self) -> None:
        bar = ttk.Frame(self.tab_chain)
        bar.pack(fill="x", pady=(0, 8))
        ttk.Button(bar, text="Verify Chain", style="Accent.TButton", command=self._verify_chain_click).pack(side="left")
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
        self.tree_chain.tag_configure("valid", background="#f0fdf4")
        self.tree_chain.tag_configure("invalid", background="#fef2f2", foreground="#991b1b")
        self.tree_chain.pack(fill="both", expand=True)
        self.tree_chain.bind("<<TreeviewSelect>>", self._on_block_selected)

        ttk.Label(self.tab_chain, text="Selected Block JSON Payload:", style="PageBg.TLabel").pack(anchor="w", pady=(8, 2))
        self.txt_block_detail = tk.Text(
            self.tab_chain, height=8, font=("Consolas", 9), state="disabled", bg="#0f172a", fg="#e2e8f0", padx=10, pady=8
        )
        self.txt_block_detail.pack(fill="x")

    def _build_paper_tab(self) -> None:
        status = ttk.LabelFrame(self.tab_paper, text="Question Paper Encrypted", padding=16)
        status.pack(fill="x", pady=(0, 12))
        self.lbl_paper_status = ttk.Label(
            status,
            text="No encrypted question paper is currently scheduled.",
            style="StatusWarn.TLabel",
        )
        self.lbl_paper_status.pack(anchor="w")

        details = ttk.LabelFrame(self.tab_paper, text="Encrypted Paper Details", padding=16)
        details.pack(fill="both", expand=True)
        self.var_encrypted_exam_id = tk.StringVar(value="-")
        self.var_original_paper = tk.StringVar(value="-")
        self.var_encrypted_package = tk.StringVar(value="-")
        self.var_original_sha = tk.StringVar(value="-")
        self.var_ciphertext_sha = tk.StringVar(value="-")
        self.var_package_sha = tk.StringVar(value="-")
        self.var_source_retained = tk.StringVar(value="Original PDF retained: No")

        rows = [
            ("Exam ID", self.var_encrypted_exam_id),
            ("Original PDF", self.var_original_paper),
            ("Encrypted Package", self.var_encrypted_package),
            ("Original SHA-256", self.var_original_sha),
            ("Ciphertext SHA-256", self.var_ciphertext_sha),
            ("Package SHA-256", self.var_package_sha),
            ("Retention", self.var_source_retained),
        ]
        for row, (label, variable) in enumerate(rows):
            ttk.Label(details, text=label + ":", font=("Segoe UI", 9, "bold")).grid(
                row=row,
                column=0,
                sticky="nw",
                pady=7,
            )
            ttk.Label(details, textvariable=variable, wraplength=850).grid(
                row=row,
                column=1,
                sticky="w",
                padx=(12, 0),
                pady=7,
            )

        buttons = ttk.Frame(self.tab_paper)
        buttons.pack(fill="x", pady=(10, 0))
        ttk.Button(buttons, text="Open Original PDF", command=self._open_original_paper).pack(side="left")

    def _open_original_paper(self) -> None:
        path = self._encrypted_paper_info.get("original_pdf")
        if not path:
            messagebox.showinfo("Original PDF", "No original PDF is currently retained.")
            return
        source = Path(path)
        if not source.exists():
            messagebox.showerror("Original PDF", f"Original PDF was not found:\n{source}")
            return
        if os.name == "nt":
            os.startfile(str(source))
        else:
            subprocess.Popen(["xdg-open", str(source)])

    def _build_nodes_tab(self) -> None:
        summary = ttk.Frame(self.tab_nodes)
        summary.pack(fill="x", pady=(0, 8))
        self.lbl_node_summary = ttk.Label(summary, text="Nodes: 0  |  Online: 0  |  Students: 0  |  Alerts: 0")
        self.lbl_node_summary.pack(side="left")
        ttk.Button(
            summary,
            text="Simulate Dummy Nodes",
            style="Accent.TButton",
            command=self._simulate_dummy_nodes,
        ).pack(side="right")

        cols = ("node_id", "name", "status", "students", "last_event", "time")
        self.tree_nodes = ttk.Treeview(self.tab_nodes, columns=cols, show="tree headings", height=10)
        self.tree_nodes.heading("#0", text="Exam Center Hierarchy")
        for col, title, width in [
            ("node_id", "Node ID", 110),
            ("name", "Name", 240),
            ("status", "Status", 130),
            ("students", "Students Logged In", 150),
            ("last_event", "Last Event", 180),
            ("time", "Time", 190),
        ]:
            self.tree_nodes.heading(col, text=title)
            self.tree_nodes.column(col, width=width)
        self.tree_nodes.tag_configure("offline", background="#f1f5f9", foreground="#64748b")
        self.tree_nodes.tag_configure("online", background="#f0fdf4", foreground="#166534")
        self.tree_nodes.tag_configure("running", background="#eff6ff", foreground="#1d4ed8")
        self.tree_nodes.tag_configure("alert", background="#fef2f2", foreground="#991b1b")
        self.tree_nodes.pack(fill="x")

        alert_bar = ttk.Frame(self.tab_nodes)
        alert_bar.pack(fill="x", pady=(8, 4))
        ttk.Label(alert_bar, text="Alerts", font=("Segoe UI", 10, "bold")).pack(side="left")
        ttk.Button(alert_bar, text="Clear Selected Alert", command=self._clear_selected_alert).pack(side="right")
        self.tree_alerts = ttk.Treeview(
            self.tab_nodes,
            columns=("node_id", "student_id", "status", "time"),
            show="headings",
            height=5,
        )
        for col, title, width in [
            ("node_id", "Node", 120),
            ("student_id", "Student", 130),
            ("status", "Status", 180),
            ("time", "Time", 190),
        ]:
            self.tree_alerts.heading(col, text=title)
            self.tree_alerts.column(col, width=width)
        self.tree_alerts.pack(fill="both", expand=True)

    def _apply_tree_tags(self, tree: ttk.Treeview) -> None:
        tree.tag_configure("ok", background="#f0fdf4", foreground="#166534")
        tree.tag_configure("active", background="#eff6ff", foreground="#1d4ed8")
        tree.tag_configure("bad", background="#fef2f2", foreground="#991b1b")
        tree.tag_configure("offline", background="#ffffff", foreground="#64748b")

    def _tag_for_status(self, status: str) -> str:
        if status == STATUS_UNLOCKED:
            return "ok"
        if status in {STATUS_PRECHECK_PASSED, STATUS_PAPER_RECEIVED}:
            return "active"
        if status in {STATUS_TAMPERED, STATUS_LOCKED_OUT}:
            return "bad"
        if status == STATUS_EXAM_CLOSED_PHONE:
            return "bad"
        if status == STATUS_COMPLETED:
            return "ok"
        if status == STATUS_OFFLINE:
            return "offline"
        return ""

    # ---- Actions ----
    def _copy_admin_ip(self) -> None:
        ips = (
            ["127.0.0.1"]
            if str(self.config.get("mode", "LOCAL_DEMO")).upper() == "LOCAL_DEMO"
            else get_local_ipv4_addresses()
        )
        self.root.clipboard_clear()
        self.root.clipboard_append(ips[0])
        self.root.update()
        messagebox.showinfo("Copied", f"Copied Admin IP: {ips[0]}")

    def _set_unlock_offset(self, seconds: int) -> None:
        dt = datetime.now() + timedelta(seconds=seconds)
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
            if pdf_path.suffix.lower() == ".pdf":
                try:
                    plaintext = repair_pdf_bytes(plaintext)
                except Exception as exc:
                    raise RuntimeError(
                        "The selected PDF cannot be repaired or opened. "
                        "Export it again from Word/LibreOffice as a new PDF and retry."
                    ) from exc
        except Exception as exc:
            messagebox.showerror("Paper Load / Conversion Error", str(exc))
            return

        enc = encrypt_paper_bytes(plaintext)
        packages_dir = self.base_dir / str(self.config.get("packages_dir", "data/packages"))
        packages_dir.mkdir(parents=True, exist_ok=True)
        pkg_path = packages_dir / f"{exam_id}.enc"
        pkg_path.write_bytes(enc["package"])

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

        self._encrypted_paper_info = {
            "exam_id": exam_id,
            "original_pdf": str(self._selected_paper_path),
            "encrypted_package": str(pkg_path),
            "original_sha256": enc["file_sha256"],
            "ciphertext_sha256": enc["ciphertext_sha256"],
            "package_sha256": enc["package_sha256"],
        }
        self.var_paper_file.set(f"Original PDF retained: {self._selected_paper_path}")
        self._refresh_paper_tab()

        if is_temp_pdf:
            secure_delete_file(pdf_path)
            shutil.rmtree(pdf_path.parent, ignore_errors=True)

        self._refresh_all_views()

    def _update_key_display(self) -> None:
        if not self._current_exam_key_b32:
            self.var_key_display.set("(not generated yet)")
            self.btn_toggle_key.configure(text="Unhide")
        elif self._key_revealed:
            self.var_key_display.set(self._current_exam_key_b32)
            self.btn_toggle_key.configure(text="Hide")
        else:
            groups = self._current_exam_key_b32.split("-")
            masked = "-".join([groups[0]] + ["****"] * (len(groups) - 2) + [groups[-1]]) if len(groups) > 2 else "****"
            self.var_key_display.set(masked)
            self.btn_toggle_key.configure(text="Unhide")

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

    def _send_encrypted_key_async(self) -> None:
        exam = self.server.get_exam()
        if exam is None:
            messagebox.showerror("No Exam Scheduled", "Encrypt and schedule an exam first.")
            return

        def worker() -> None:
            results = self.server.send_encrypted_key_to_students()
            summary = "\n".join(f"{sid}: {res}" for sid, res in results.items()) or "No students targeted."
            self.root.after(0, lambda: (self._refresh_all_views(), messagebox.showinfo("Encrypted Key Push", summary)))

        threading.Thread(target=worker, daemon=True).start()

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
            ips = (
                "127.0.0.1"
                if str(self.config.get("mode", "LOCAL_DEMO")).upper() == "LOCAL_DEMO"
                else ", ".join(get_local_ipv4_addresses())
            )
            self.lbl_server_info.configure(
                text=f"Exam Controller ({self._logged_in_user})   |   Admin IP(s): {ips}   |   TCP Port: {port}"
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
                foreground="#15803d",
            )
            self.lbl_exam_summary.configure(
                text=f"Exam: {exam.exam_id}  |  Unlock reached — Click 'Send Encrypted Key' or let students request"
            )
        else:
            self.lbl_countdown.configure(text="EXAM ENDED (00:00:00)", foreground="#b91c1c")
            self.lbl_exam_summary.configure(text=f"Exam: {exam.exam_id}  |  Window closed")
            if self._last_timeout_logged_exam_id != exam.exam_id:
                self._last_timeout_logged_exam_id = exam.exam_id
                self.blockchain.add_event(
                    "EXAM_TIMEOUT",
                    {"exam_id": exam.exam_id, "reason": "Server exam duration elapsed"},
                )
                self._refresh_chain_view()

    def _refresh_paper_tab(self) -> None:
        info = self._encrypted_paper_info
        if not info:
            return
        self.lbl_paper_status.configure(
            text="Question Paper Encrypted — original PDF retained",
            style="StatusOK.TLabel",
        )
        self.var_encrypted_exam_id.set(info["exam_id"])
        self.var_original_paper.set(info["original_pdf"])
        self.var_encrypted_package.set(info["encrypted_package"])
        self.var_original_sha.set(info["original_sha256"])
        self.var_ciphertext_sha.set(info["ciphertext_sha256"])
        self.var_package_sha.set(info["package_sha256"])
        self.var_source_retained.set("Original PDF retained: Yes")

    def _refresh_all_views(self) -> None:
        snapshot = self.profiles.snapshot()
        self._refresh_paper_tab()
        prev_selected = {self.list_auth_students.get(i).split(" | ")[0] for i in self.list_auth_students.curselection()}
        self.list_auth_students.delete(0, "end")
        for idx, (prof, _) in enumerate(snapshot):
            label = f"{prof.student_id} | {prof.name} ({prof.center_id}) {'[ALLOWED]' if prof.allowed else '[BLOCKED]'}"
            self.list_auth_students.insert("end", label)
            if prof.student_id in prev_selected or (not prev_selected and prof.allowed):
                self.list_auth_students.selection_set(idx)

        for item in self.tree_delivery.get_children():
            self.tree_delivery.delete(item)
        for prof, live in snapshot:
            tag = self._tag_for_status(live.status)
            self.tree_delivery.insert("", "end", values=(prof.student_id, live.status, live.delivery_status), tags=(tag,))

        for item in self.tree_students.get_children():
            self.tree_students.delete(item)
        for prof, live in snapshot:
            tag = self._tag_for_status(live.status)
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
                    "ALIVE"
                    if live.camera_last_seen_ms > 0 and now_ms() - live.camera_last_seen_ms <= 15_000
                    else "NO HEARTBEAT",
                    live.delivery_status,
                    live.wrong_attempts,
                    live.remote_addr or "-",
                ),
                tags=(tag,),
            )

        self._refresh_chain_view()
        self._refresh_nodes_view()

    def _refresh_nodes_view(self) -> None:
        nodes = self.node_registry.snapshot()
        counts = self.node_registry.counts()
        self.lbl_node_summary.configure(
            text=(
                f"Nodes: {counts['total_nodes']}  |  Online: {counts['online_nodes']}  |  "
                f"Students: {counts['total_students']}  |  Alerts: {counts['active_alerts']}"
            )
        )
        for item in self.tree_nodes.get_children():
            self.tree_nodes.delete(item)
        self.tree_nodes.insert(
            "",
            "end",
            iid="MAIN-ADMIN",
            text="MAIN-ADMIN",
            values=("MAIN-ADMIN", "Main Exam Center", "ONLINE", "", "ROOT", ""),
            tags=("running",),
        )
        for node in nodes:
            tag = {
                "OFFLINE": "offline",
                "ONLINE": "online",
                "EXAM_RUNNING": "running",
                "ALERT": "alert",
            }.get(node.status, "offline")
            node_iid = f"node-{node.node_id}"
            self.tree_nodes.insert(
                "MAIN-ADMIN",
                "end",
                iid=node_iid,
                text=node.node_id,
                values=(
                    node.node_id,
                    node.name,
                    node.status,
                    len(node.students or []),
                    node.last_event,
                    node.last_event_time,
                ),
                tags=(tag,),
            )
            for student_id in node.students or []:
                self.tree_nodes.insert(
                    node_iid,
                    "end",
                    iid=f"student-{node.node_id}-{student_id}",
                    text=student_id,
                    values=(student_id, "Student", "CONNECTED", "", "LOGIN", ""),
                )
            if node.status == ALERT and node.node_id not in self._alert_popup_shown:
                self._alert_popup_shown.add(node.node_id)
                self._show_alert_popup(node.node_id, node.name)

        for item in self.tree_alerts.get_children():
            self.tree_alerts.delete(item)
        for prof, live in self.profiles.snapshot():
            if live.status == "TERMINATED - PHONE":
                self.tree_alerts.insert(
                    "",
                    "end",
                    values=(prof.center_id, prof.student_id, live.status, live.last_seen_ms),
                )

    def _clear_selected_alert(self) -> None:
        selection = self.tree_nodes.selection()
        if not selection:
            messagebox.showinfo("Select Node", "Select a node first.")
            return
        selected = selection[0]
        if selected.startswith("student-"):
            selected = str(self.tree_nodes.parent(selected))
        node_id = selected.removeprefix("node-")
        self.node_registry.clear_alert(node_id)
        self._alert_popup_shown.discard(node_id)
        self._refresh_nodes_view()

    def _show_alert_popup(self, node_id: str, node_name: str) -> None:
        student_id = ""
        for prof, live in self.profiles.snapshot():
            if prof.center_id == node_id and live.status == "TERMINATED - PHONE":
                student_id = prof.student_id
                break
        self.root.bell()
        popup = tk.Toplevel(self.root)
        popup.title("Mobile Phone Detection Alert")
        popup.transient(self.root)
        popup.grab_set()
        ttk.Label(
            popup,
            text=(
                f"ALERT: Mobile phone detected — Node {node_id} ({node_name}), "
                f"Student {student_id or 'unknown'}, {datetime.now().strftime('%H:%M:%S')}"
            ),
            wraplength=620,
            padding=18,
        ).pack()
        buttons = ttk.Frame(popup, padding=12)
        buttons.pack(fill="x")
        ttk.Button(buttons, text="View Evidence", command=self._view_latest_evidence).pack(side="left")
        ttk.Button(
            buttons,
            text="Clear Alert",
            command=lambda: (self.node_registry.clear_alert(node_id), popup.destroy(), self._refresh_nodes_view()),
        ).pack(side="right")

    def _view_latest_evidence(self) -> None:
        evidence_dir = self.base_dir / "data" / "evidence"
        if not evidence_dir.exists():
            messagebox.showinfo("Evidence", "No evidence snapshot is available.")
            return
        files = sorted(evidence_dir.glob("*.jpg"), key=lambda p: p.stat().st_mtime, reverse=True)
        if not files:
            messagebox.showinfo("Evidence", "No evidence snapshot is available.")
            return
        path = str(files[0])
        if os.name == "nt":
            os.startfile(path)
        else:
            subprocess.Popen(["xdg-open", path])

    def _simulate_dummy_nodes(self) -> None:
        threading.Thread(target=self.server.simulate_dummy_nodes, daemon=True).start()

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
            is_ok = self._chain_valid_map.get(block.index, False)
            mark = "✓" if is_ok else "✗"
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
                tags=("valid" if is_ok else "invalid",),
            )

    def _on_close(self) -> None:
        self.server.stop()
        self.root.destroy()
