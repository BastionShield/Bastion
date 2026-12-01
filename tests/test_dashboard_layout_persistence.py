import os
import sqlite3
import tempfile
import unittest
from contextlib import closing

from core import auth
from core.auth import AuthManager


class DashboardLayoutPersistenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "shield.db")
        self.manager = AuthManager(shield_db_path=self.db, secret_dir=self.tmp.name)
        ok, user = self.manager.bootstrap_admin("owner", "test-password-123", "Owner")
        self.assertTrue(ok, user)
        self.user = user

    def sign_in(self):
        auth._INITIALIZED_AUTH_DBS.clear()  # as after a restart
        manager = AuthManager(shield_db_path=self.db, secret_dir=self.tmp.name)
        return manager.authenticate("owner", "test-password-123")

    def test_new_account_starts_with_client_activity_first(self):
        self.assertEqual(self.user["dashboard_section_order"], ["clients", "actions", "traffic"])

    def test_every_section_order_is_kept_after_signing_in_again(self):
        for order in (["actions", "clients", "traffic"], ["actions", "traffic", "clients"],
                      ["traffic", "actions", "clients"], ["traffic", "clients", "actions"],
                      ["clients", "traffic", "actions"], ["clients", "actions", "traffic"]):
            with self.subTest(order=order):
                ok, saved = self.manager.update_user_dashboard_preferences(
                    self.user["id"], ["blocked", "queries"], "top", order)
                self.assertTrue(ok, saved)
                again = self.sign_in()
                self.assertEqual(again["dashboard_section_order"], order)
                self.assertEqual(again["dashboard_kpi_order"], ["blocked", "queries"])
                self.assertEqual(again["dashboard_kpi_position"], "top")

    def test_previous_default_order_is_updated_only_once(self):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("ALTER TABLE users DROP COLUMN dashboard_layout_version")
            conn.execute("""UPDATE users SET dashboard_section_order = '["actions","clients","traffic"]'""")
        self.assertEqual(self.sign_in()["dashboard_section_order"], ["clients", "actions", "traffic"])
        ok, _ = self.manager.update_user_dashboard_preferences(
            self.user["id"], ["blocked"], "right", ["actions", "clients", "traffic"])
        self.assertTrue(ok)
        self.assertEqual(self.sign_in()["dashboard_section_order"], ["actions", "clients", "traffic"])


if __name__ == "__main__":
    unittest.main()
