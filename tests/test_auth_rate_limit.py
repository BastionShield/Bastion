"""In-memory login throttle tests, independent of the user database."""
import threading
import os
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from core.auth import AuthManager


class LoginRateLimitTests(unittest.TestCase):
    def setUp(self):
        self.auth = AuthManager.__new__(AuthManager)
        self.auth._login_rate_lock = threading.Lock()
        self.auth._login_failures = {}

    def test_identity_limit_clears_after_window(self):
        for attempt in range(self.auth.LOGIN_RATE_IDENTITY_LIMIT):
            self.auth._record_login_failure("192.168.1.8", "admin", now=100.0 + attempt)
        self.assertTrue(self.auth._login_is_rate_limited("192.168.1.8", "admin", now=104.0))
        self.assertFalse(self.auth._login_is_rate_limited("192.168.1.8", "admin", now=405.0))

    def test_ip_limit_applies_across_usernames(self):
        for attempt in range(self.auth.LOGIN_RATE_IP_LIMIT):
            self.auth._record_login_failure("192.168.1.8", f"user-{attempt}", now=100.0 + attempt)
        self.assertTrue(self.auth._login_is_rate_limited("192.168.1.8", "another-user", now=112.0))
        self.assertFalse(self.auth._login_is_rate_limited("192.168.1.9", "another-user", now=112.0))


class SessionSecretTests(unittest.TestCase):
    def test_key_persists_byte_for_byte_and_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            auth = AuthManager.__new__(AuthManager)
            auth.secret_path = str(Path(tmp) / "session_secret.key")
            expected = b" \x00session-signing-key \n"
            with patch("core.auth.secrets.token_bytes", return_value=expected):
                first = auth._load_or_create_secret()
            second = auth._load_or_create_secret()
            self.assertEqual(first, expected)
            self.assertEqual(second, expected)
            if os.name == "posix":
                self.assertEqual(os.stat(auth.secret_path).st_mode & 0o777, 0o600)

    def test_unavailable_key_storage_fails_clearly_instead_of_using_ephemeral_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            blocker = Path(tmp) / "not-a-directory"
            blocker.write_text("file")
            auth = AuthManager.__new__(AuthManager)
            auth.secret_path = str(blocker / "session_secret.key")
            with self.assertRaisesRegex(RuntimeError, "Cannot securely load or persist"):
                auth._load_or_create_secret()

    def test_legacy_users_table_migrates_appearance_and_dashboard_preferences(self):
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "shield.db"
            with sqlite3.connect(db_path) as conn:
                conn.execute("""
                    CREATE TABLE users (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        username TEXT UNIQUE NOT NULL,
                        display_name TEXT NOT NULL DEFAULT '',
                        password_hash TEXT NOT NULL,
                        role TEXT NOT NULL DEFAULT 'user',
                        assigned_devices TEXT NOT NULL DEFAULT '[]',
                        must_change_password INTEGER NOT NULL DEFAULT 0,
                        created_at REAL NOT NULL,
                        last_login REAL DEFAULT NULL
                    )
                """)
                conn.execute(
                    "INSERT INTO users (username, display_name, password_hash, created_at) VALUES (?, ?, ?, ?)",
                    ("legacy-user", "Legacy User", "existing-hash", 100.0),
                )

            auth = AuthManager(str(db_path), secret_dir=tmp)
            user = auth.get_user_by_id(1)
            self.assertEqual(user["username"], "legacy-user")
            self.assertEqual(user["appearance_theme"], "")
            self.assertEqual(user["dashboard_kpi_order"], [])
            self.assertEqual(user["dashboard_kpi_position"], "right")
            with sqlite3.connect(db_path) as conn:
                columns = {row[1] for row in conn.execute("PRAGMA table_info(users)")}
            self.assertTrue({"appearance_theme", "dashboard_kpi_order", "dashboard_kpi_position"}.issubset(columns))


if __name__ == "__main__":
    unittest.main()
