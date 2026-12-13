"""Entrypoint for the Exam Controller Admin desktop application."""

from __future__ import annotations

import json
import os
import sys
import tkinter as tk
from pathlib import Path
from tkinter import messagebox

from blockchain import Blockchain, ChainTamperError
from gui import AdminAppGUI
from profiles import AdminAuthStore, ProfileStore


def load_config(base_dir: Path) -> dict:
    config_path = base_dir / "config.json"
    if not config_path.exists():
        raise FileNotFoundError(f"Missing configuration file: {config_path}")
    return json.loads(config_path.read_text(encoding="utf-8"))


def main() -> int:
    base_dir = Path(__file__).resolve().parent
    config = load_config(base_dir)

    root = tk.Tk()
    chain_path = base_dir / str(config.get("chain_file", "data/chain.json"))
    difficulty = int(config.get("pow_difficulty", 3))

    try:
        blockchain = Blockchain(chain_path, difficulty=difficulty)
    except ChainTamperError as exc:
        root.withdraw()
        messagebox.showerror(
            "CRITICAL SECURITY ALERT — BLOCKCHAIN CORRUPTED",
            f"Startup validation of {chain_path} FAILED.\n\n{exc}\n\n"
            "Refusing to run the Exam Controller until the tampered chain is resolved.",
        )
        root.destroy()
        return 2

    profiles = ProfileStore(base_dir / str(config.get("profiles_file", "data/profiles.json")))
    auth_store = AdminAuthStore(
        base_dir / str(config.get("admin_auth_file", "data/admin_auth.json")),
        iterations=int(config.get("admin_pbkdf2_iterations", 200_000)),
    )

    AdminAppGUI(
        root=root,
        config=config,
        base_dir=base_dir,
        blockchain=blockchain,
        profiles=profiles,
        auth_store=auth_store,
        initial_paper_path=os.environ.get("EXAMSEC_DEMO_PAPER"),
    )
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
