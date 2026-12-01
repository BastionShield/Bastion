"""AI verdict "Allow" must save promptly, and first-run errors must say what to do."""
import contextlib
import errno
import io
import os
import socket
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from email.message import Message
from pathlib import Path
from unittest.mock import AsyncMock, Mock, patch

import bastion
from core.server import create_dns_listener_sockets
from web.app import BastionDashboardHandler


class VerdictAllowTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        for name in ("bastion_app", "warden_app"):
            patcher = patch.object(BastionDashboardHandler, name, None, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = bastion.Bastion(data_dir=self._tmp.name, port=15353)
        self.db = self.app.cache.db_path
        self.execute(
            "INSERT INTO verdicts (domain, category, confidence, reason, updated_at, enabled) "
            "VALUES ('flagged.example', 'ads', 90, 'test', 1, 1)"
        )

    def execute(self, sql, params=()):
        with closing(sqlite3.connect(self.db, timeout=2.0)) as conn, conn:
            return conn.execute(sql, params).fetchall()

    def act(self, payload):
        handler = BastionDashboardHandler.__new__(BastionDashboardHandler)
        handler._app = lambda: self.app
        responses = []
        handler._send_json = lambda body, st=200, headers=None: responses.append((body, st))
        started = time.monotonic()
        handler.handle_verdict_action(payload)
        return responses[-1], time.monotonic() - started

    def rule_rows(self):
        # The table is created the first time the dashboard code touches rules.
        if not self.execute("SELECT 1 FROM sqlite_master WHERE name = 'whitelist_entries'"):
            return []
        return self.execute("SELECT pattern, rule_action, source FROM whitelist_entries")

    def verdict_enabled(self):
        return self.execute("SELECT enabled FROM verdicts WHERE domain = 'flagged.example'")[0][0]

    def test_allow_saves_the_rule_promptly_and_disables_the_verdict(self):
        (body, status), elapsed = self.act({"action": "allow", "domain": "Flagged.Example."})
        self.assertEqual((status, body["status"]), (200, "success"), body)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(self.rule_rows(),
                         [("flagged.example", "allow", "Allowed via Experimental AI")])
        self.assertEqual(self.verdict_enabled(), 0)
        self.assertTrue(self.app.guards.match_custom_allow_only("flagged.example", include_builtin=False)[0])

    def test_allow_survives_a_restart(self):
        self.act({"action": "allow", "domain": "flagged.example"})
        restarted = bastion.Bastion(data_dir=self._tmp.name, port=15353)
        self.assertTrue(restarted.guards.match_custom_allow_only("flagged.example", include_builtin=False)[0])

    def test_rejected_allow_reports_an_error_and_keeps_the_verdict(self):
        with patch.object(self.app.guards, "set_custom_rule", return_value=(False, "Invalid pattern")):
            (body, status), _elapsed = self.act({"action": "allow", "domain": "flagged.example"})
        self.assertEqual((status, body["message"]), (400, "Invalid pattern"))
        self.assertEqual(self.verdict_enabled(), 1)
        self.assertEqual(self.rule_rows(), [])

    def test_block_after_allow_still_works(self):
        self.act({"action": "allow", "domain": "flagged.example"})
        (body, status), elapsed = self.act({"action": "block", "domain": "flagged.example"})
        self.assertEqual((status, body["status"]), (200, "success"), body)
        self.assertLess(elapsed, 5.0)
        self.assertEqual(self.verdict_enabled(), 1)
        self.assertEqual(self.rule_rows(), [])


class DashboardHostMessageTests(unittest.TestCase):
    def reject(self, host, path="/api/auth/bootstrap", origin=None, allowed=None, fetch_site=None):
        handler = BastionDashboardHandler.__new__(BastionDashboardHandler)
        handler._get_auth_manager = lambda: Mock(has_any_users=lambda: False)
        handler._current_user = lambda: None if "/auth/" in path else {"id": 1, "role": "admin"}
        responses = []
        handler._send_json = lambda body, st=200, headers=None: responses.append((body, st))
        handler.headers = Message()
        handler.headers["Host"] = host
        handler.headers["Origin"] = origin or f"http://{host}"
        if fetch_site:
            handler.headers["Sec-Fetch-Site"] = fetch_site
        env = {} if allowed is None else {"BASTION_ALLOWED_HOSTS": allowed}
        with patch.dict(os.environ, env):
            if allowed is None:
                os.environ.pop("BASTION_ALLOWED_HOSTS", None)
            accepted, _user = handler._require_auth(path, "POST")
        self.assertFalse(accepted)
        body, status = responses[-1]
        self.assertEqual(status, 403)
        return body["message"]

    def test_unlisted_names_and_tailscale_addresses_explain_the_setting(self):
        for host, shown in (("bastion.local:8080", "'bastion.local'"), ("pi.lan", "'pi.lan'"),
                            ("100.101.102.103:8080", "'100.101.102.103'")):
            for path in ("/api/auth/bootstrap", "/api/auth/login", "/api/settings"):
                message = self.reject(host, path=path)
                self.assertIn("BASTION_ALLOWED_HOSTS", message)
                self.assertIn(shown, message)
                self.assertIn("replaces the built-in defaults", message)

    def test_message_when_the_setting_is_already_in_use(self):
        message = self.reject("192.168.1.10:8080", allowed="bastion.example.net")
        self.assertIn("'192.168.1.10' is not allowed by BASTION_ALLOWED_HOSTS", message)
        self.assertIn("only the hosts listed there are accepted", message)

    def test_origin_problems_keep_the_generic_message(self):
        self.assertEqual(self.reject("192.168.1.10:8080", origin="http://attacker.example"),
                         "Same-origin request required")
        self.assertEqual(self.reject("bastion.local", fetch_site="cross-site"),
                         "Same-origin request required")


class PortInUseTests(unittest.TestCase):
    def run_main(self, error, stderr):
        app = Mock()
        app.run = AsyncMock(side_effect=error)
        with patch.object(bastion, "Bastion", return_value=app), \
                patch("sys.argv", ["bastion.py", "--port", "5300"]), \
                contextlib.redirect_stderr(stderr):
            bastion.main()

    def test_real_listener_conflict_reports_address_in_use(self):
        with closing(socket.socket(socket.AF_INET, socket.SOCK_STREAM)) as busy:
            busy.bind(("0.0.0.0", 0))
            busy.listen()
            with self.assertRaises(OSError) as caught:
                create_dns_listener_sockets(busy.getsockname()[1])
        self.assertEqual(caught.exception.errno, errno.EADDRINUSE)

    def test_port_in_use_exits_with_guidance(self):
        stderr = io.StringIO()
        with self.assertRaises(SystemExit) as caught:
            self.run_main(OSError(errno.EADDRINUSE, "Address already in use"), stderr)
        self.assertEqual(caught.exception.code, 1)
        self.assertIn("DNS port 5300 is already in use", stderr.getvalue())
        self.assertIn("sport = :5300", stderr.getvalue())

    def test_other_os_errors_are_not_disguised(self):
        with self.assertRaises(OSError) as caught:
            self.run_main(OSError(errno.ENETDOWN, "Network is down"), io.StringIO())
        self.assertEqual(caught.exception.errno, errno.ENETDOWN)


if __name__ == "__main__":
    unittest.main()
