"""Restricted read-only accounts must never fall back to network-wide data."""
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock

from core.auth import AuthManager
from web.app import BastionDashboardHandler


MAC_ONLY = {"id": 5, "role": "user", "assigned_devices": ["aa:bb:cc:dd:ee:ff"]}
NAME_ONLY = {"id": 6, "role": "user", "assigned_devices": ["kids-tablet"]}
IP_USER = {"id": 7, "role": "user", "assigned_devices": ["192.168.1.9"]}
UNRESTRICTED = {"id": 8, "role": "user", "assigned_devices": []}


class ScopeDecisionTests(unittest.TestCase):
    def test_any_assignment_restricts_a_readonly_account(self):
        for user in (MAC_ONLY, NAME_ONLY, IP_USER):
            self.assertTrue(BastionDashboardHandler._is_scoped_readonly(user), user)

    def test_unassigned_readonly_and_admin_are_not_restricted(self):
        self.assertFalse(BastionDashboardHandler._is_scoped_readonly(UNRESTRICTED))
        self.assertFalse(BastionDashboardHandler._is_scoped_readonly(
            {"role": "user", "assigned_devices": ["  "]}))
        self.assertFalse(BastionDashboardHandler._is_scoped_readonly(
            {"role": "admin", "assigned_devices": ["192.168.1.9"]}))

    def test_mac_and_name_entries_grant_no_client_records(self):
        record = {"mac_address": "aa:bb:cc:dd:ee:ff", "display_name": "kids-tablet",
                  "ips": ["192.168.1.9"], "last_ip": "192.168.1.9"}
        for user in (MAC_ONLY, NAME_ONLY):
            self.assertIsNone(BastionDashboardHandler._scope_client_record(user, record))
            self.assertEqual(BastionDashboardHandler._scope_ip_map(user, {"192.168.1.9": record}), {})


class RestrictedViewTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = str(Path(self.tmp.name) / "cache.db")
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute(
                "CREATE TABLE query_history (id INTEGER PRIMARY KEY, timestamp REAL, client_ip TEXT, "
                "domain TEXT, qtype TEXT, action TEXT, action_detail TEXT, category TEXT, blocklist TEXT)"
            )
            conn.execute("CREATE TABLE verdicts (domain TEXT, confidence REAL, reason TEXT)")
            now = time.time()
            for ip, domain in (("192.168.1.9", "mine.example"), ("192.168.1.50", "other.example")):
                conn.execute(
                    "INSERT INTO query_history (timestamp, client_ip, domain, qtype, action, action_detail, "
                    "category, blocklist) VALUES (?, ?, ?, 'A', 'allowed', 'allow', '', '-')",
                    (now - 1, ip, domain),
                )

    def handler(self, user):
        instance = BastionDashboardHandler.__new__(BastionDashboardHandler)
        instance._current_user = lambda: user

        def connect():
            conn = sqlite3.connect(self.db)
            conn.row_factory = sqlite3.Row
            return conn

        instance._get_conn = connect
        instance._ensure_state_tables = lambda conn: None
        instance._get_subnet_policy_engine = lambda: None
        instance._app = lambda: Mock()
        instance.responses = []
        instance._send_json = lambda payload, st=200, headers=None: instance.responses.append((payload, st))
        return instance

    def response(self, user, method, *args):
        handler = self.handler(user)
        getattr(handler, method)(*args)
        payload, status = handler.responses[-1]
        self.assertEqual(status, 200, payload)
        return payload

    def chart_ips(self, user):
        return sorted({row["client_ip"] for row in self.response(user, "serve_24h_chart_api")["rows"]})

    def history_ips(self, user):
        return sorted({row["client_ip"] for row in self.response(user, "serve_query_history_api", {})["rows"]})

    def test_24_hour_chart_follows_the_assignment(self):
        # A just-after-midnight run would place the sample rows in yesterday's chart.
        if time.localtime(time.time() - 1).tm_mday != time.localtime().tm_mday:
            self.skipTest("sample rows crossed local midnight")
        self.assertEqual(self.chart_ips(MAC_ONLY), [])
        self.assertEqual(self.chart_ips(NAME_ONLY), [])
        self.assertEqual(self.chart_ips(IP_USER), ["192.168.1.9"])
        self.assertEqual(self.chart_ips(UNRESTRICTED), ["192.168.1.50", "192.168.1.9"])

    def test_query_history_follows_the_assignment(self):
        self.assertEqual(self.history_ips(MAC_ONLY), [])
        self.assertEqual(self.history_ips(IP_USER), ["192.168.1.9"])
        self.assertEqual(self.history_ips(UNRESTRICTED), ["192.168.1.50", "192.168.1.9"])

    def test_query_history_rejects_a_client_filter_without_access(self):
        handler = self.handler(MAC_ONLY)
        handler.serve_query_history_api({"client": ["192.168.1.50"]})
        self.assertEqual(handler.responses[-1][1], 403)

    def test_rankings_are_empty_without_an_assigned_ip(self):
        self.assertEqual(
            self.response(MAC_ONLY, "serve_rankings_api", "allowedDomains")["rankings"], [])
        self.assertEqual(
            self.response(MAC_ONLY, "serve_rankings_api", "allowedDomains", "other.example")["clients"], [])
        self.assertEqual(
            [r["domain"] for r in self.response(IP_USER, "serve_rankings_api", "allowedDomains")["rankings"]],
            ["mine.example"])

    def test_live_rates_cover_only_the_account_addresses(self):
        latest = {"qps": 900, "blocked_qps": 300, "latency_ms": 12}
        BastionDashboardHandler._apply_scoped_live_rates(
            latest, [{"ts": 1, "allow": 2, "block_ai": 1, "block_static": 3}],
            [{"ts": 1, "clients": {"tablet": 6}}])
        self.assertEqual((latest["qps"], latest["blocked_qps"], latest["latency_ms"]), (6, 4, 12))
        self.assertEqual(latest["client_qps"], {"tablet": 6})


class AssignmentValidationTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.auth = AuthManager(str(Path(self.tmp.name) / "shield.db"))

    def create(self, name, devices):
        return self.auth.create_user(name, "password123", assigned_devices=devices)

    def test_ip_addresses_are_accepted(self):
        ok, user = self.create("viewer", ["192.168.1.9", "ip:192.168.1.10", "fd00::5", " "])
        self.assertTrue(ok, user)
        self.assertEqual(BastionDashboardHandler._assigned_ip_set(user),
                         {"192.168.1.9", "192.168.1.10", "fd00::5"})

    def test_non_ip_entries_are_rejected_on_create(self):
        for index, bad in enumerate((["aa:bb:cc:dd:ee:ff"], ["kids-tablet"], ["192.168.1.0/24"],
                                     ["192.168.1.9", "AA-BB-CC-DD-EE-FF"], "192.168.1.9, laptop")):
            ok, message = self.create(f"viewer{index}", bad)
            self.assertFalse(ok, bad)
            self.assertIn("IP addresses", message)
        self.assertEqual(self.auth.list_users(), [])

    def test_wrong_type_cannot_silently_remove_a_restriction(self):
        _, user = self.create("viewer", ["192.168.1.9"])
        for bad in ({"ip": "192.168.1.9"}, 5, False):
            ok, _message = self.auth.update_user_admin(user["id"], assigned_devices=bad)
            self.assertFalse(ok, bad)
        self.assertEqual(self.auth.list_users()[0]["assigned_devices"], ["192.168.1.9"])

    def test_rejected_update_keeps_the_saved_assignment(self):
        _, user = self.create("viewer", ["192.168.1.9"])
        ok, _message = self.auth.update_user_admin(user["id"], assigned_devices=["aa:bb:cc:dd:ee:ff"])
        self.assertFalse(ok)
        self.assertEqual(self.auth.list_users()[0]["assigned_devices"], ["192.168.1.9"])

    def test_saved_mac_assignment_stays_restricted_through_unrelated_updates(self):
        _, user = self.create("viewer", ["192.168.1.9"])
        with closing(sqlite3.connect(self.auth.shield_db_path)) as conn, conn:
            conn.execute("UPDATE users SET assigned_devices = ? WHERE id = ?",
                         ('["aa:bb:cc:dd:ee:ff"]', user["id"]))
        ok, updated = self.auth.update_user_admin(user["id"], display_name="Renamed")
        self.assertTrue(ok, updated)
        self.assertEqual(updated["assigned_devices"], ["aa:bb:cc:dd:ee:ff"])
        self.assertTrue(BastionDashboardHandler._is_scoped_readonly(updated))

    def test_clearing_the_assignment_is_still_allowed(self):
        _, user = self.create("viewer", ["192.168.1.9"])
        ok, updated = self.auth.update_user_admin(user["id"], assigned_devices=[])
        self.assertTrue(ok, updated)
        self.assertEqual(updated["assigned_devices"], [])


if __name__ == "__main__":
    unittest.main()
