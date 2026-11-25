#!/usr/bin/env python3
"""Offline, local recovery for a Bastion account password."""

import argparse
import getpass
import os
import sqlite3
import sys
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from core.auth import hash_password


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Reset a Bastion account password locally; the account must change it at next login."
    )
    parser.add_argument("--username", required=True, help="Existing Bastion username to reset")
    parser.add_argument(
        "--data-dir",
        default=os.environ.get("BASTION_DATA_DIR") or str(PROJECT_ROOT / "data"),
        help="Bastion data directory (defaults to BASTION_DATA_DIR or ./data)",
    )
    args = parser.parse_args()
    username = args.username.strip()
    if not username:
        parser.error("--username cannot be blank")

    db_path = Path(args.data_dir).expanduser().resolve() / "shield.db"
    if not db_path.is_file():
        print(f"Bastion account database not found: {db_path}", file=sys.stderr)
        print("Check --data-dir; no database was created or changed.", file=sys.stderr)
        return 2

    try:
        conn = sqlite3.connect(str(db_path), timeout=20.0)
        conn.row_factory = sqlite3.Row
        try:
            table = conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='users'"
            ).fetchone()
            if not table:
                print(f"No Bastion users table found in {db_path}; no changes made.", file=sys.stderr)
                return 2
            user = conn.execute(
                "SELECT id, username FROM users WHERE LOWER(username)=LOWER(?)", (username,)
            ).fetchone()
            if not user:
                print(f"Bastion user {username!r} was not found; no changes made.", file=sys.stderr)
                return 2

            actual_username = str(user["username"])
            print(f"Database: {db_path}")
            print(f"Account:  {actual_username}")
            print("Stop Bastion before continuing. This operation does not read or change session_secret.key.")
            if input(f"Type {actual_username} to confirm the reset: ").strip() != actual_username:
                print("Confirmation did not match; no changes made.")
                return 1

            password = getpass.getpass("New temporary password (minimum 6 characters): ")
            confirm = getpass.getpass("Confirm temporary password: ")
            if len(password) < 6:
                print("Password must be at least 6 characters; no changes made.", file=sys.stderr)
                return 1
            if password != confirm:
                print("Passwords do not match; no changes made.", file=sys.stderr)
                return 1

            password_hash = hash_password(password)
            with conn:
                current = conn.execute(
                    "SELECT id FROM users WHERE id = ? AND username = ?",
                    (int(user["id"]), actual_username),
                ).fetchone()
                if not current:
                    print("The account changed during recovery; no changes made.", file=sys.stderr)
                    return 2
                conn.execute(
                    "UPDATE users SET password_hash = ?, must_change_password = 1 WHERE id = ?",
                    (password_hash, int(user["id"])),
                )
        finally:
            conn.close()
    except (sqlite3.Error, OSError, RuntimeError, ValueError) as exc:
        print(f"Password reset failed: {exc}", file=sys.stderr)
        return 2

    print("Password reset. The account must choose a new password at next login.")
    print("Existing sessions will be rejected on their next request when Bastion is running again.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
