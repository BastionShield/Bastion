"""Authorization gate tests; no socket server or application database is started."""
import unittest
import os
from email.message import Message
from unittest.mock import Mock
from unittest.mock import patch

from web.app import BastionDashboardHandler


class RequireAuthTests(unittest.TestCase):
    def handler(self, user):
        instance = BastionDashboardHandler.__new__(BastionDashboardHandler)
        instance._get_auth_manager = lambda: Mock(has_any_users=lambda: True)
        instance._current_user = lambda: user
        instance._readonly_get_allowed = lambda path: path == "/api/stats"
        instance.responses = []
        instance._send_json = lambda payload, status=200: instance.responses.append((payload, status))
        instance.headers = Message()
        instance.headers["Host"] = "192.168.1.10:8080"
        instance.headers["Origin"] = "http://192.168.1.10:8080"
        instance.client_address = ("192.168.1.10", 50000)
        return instance

    def test_unauthenticated_state_change_is_rejected(self):
        allowed, _ = self.handler(None)._require_auth("/api/settings", "POST")
        self.assertFalse(allowed)

    def test_readonly_user_cannot_mutate_even_approved_dashboard_data(self):
        user = {"id": 4, "role": "user", "assigned_devices": ["192.168.1.9"]}
        handler = self.handler(user)
        allowed, _ = handler._require_auth("/api/settings", "POST")
        self.assertFalse(allowed)
        self.assertEqual(handler.responses[-1][1], 403)

    def test_readonly_user_can_read_dashboard_stats(self):
        user = {"id": 4, "role": "user", "assigned_devices": ["192.168.1.9"]}
        allowed, _ = self.handler(user)._require_auth("/api/stats", "GET")
        self.assertTrue(allowed)

    def test_readonly_assigned_ip_is_the_only_visible_client_address(self):
        user = {"role": "user", "assigned_devices": ["ip:192.168.1.9"]}
        self.assertEqual(BastionDashboardHandler._assigned_ip_set(user), {"192.168.1.9"})
        record = {
            "mac_address": "aa:bb:cc:dd:ee:ff",
            "ips": ["192.168.1.9", "192.168.1.10"],
            "last_ip": "192.168.1.10",
        }
        scoped = BastionDashboardHandler._scope_client_record(user, record)
        self.assertEqual(scoped["ips"], ["192.168.1.9"])
        self.assertEqual(scoped["last_ip"], "192.168.1.9")
        self.assertIsNone(BastionDashboardHandler._scope_client_record(
            user, {"mac_address": "11:22:33:44:55:66", "ips": ["192.168.1.10"]}
        ))

    def test_readonly_without_assignment_can_view_network_wide_client_records(self):
        user = {"role": "user", "assigned_devices": []}
        record = {"mac_address": "aa:bb:cc:dd:ee:ff", "ips": ["192.168.1.9"]}
        self.assertEqual(BastionDashboardHandler._scope_client_record(user, record), record)

    def test_authenticated_write_rejects_missing_origin(self):
        handler = self.handler({"id": 1, "role": "admin"})
        del handler.headers["Origin"]
        allowed, _ = handler._require_auth("/api/settings", "POST")
        self.assertFalse(allowed)
        self.assertEqual(handler.responses[-1][1], 403)

    def test_authenticated_write_rejects_cross_origin_and_scheme_mismatch(self):
        for origin in ("https://attacker.example", "https://bastion.local:8080"):
            with self.subTest(origin=origin):
                handler = self.handler({"id": 1, "role": "admin"})
                handler.headers.replace_header("Origin", origin)
                allowed, _ = handler._require_auth("/api/settings", "POST")
                self.assertFalse(allowed)
                self.assertEqual(handler.responses[-1][1], 403)

    def test_login_endpoint_requires_same_origin_even_without_a_session(self):
        handler = self.handler(None)
        handler.headers.replace_header("Origin", "http://attacker.example")
        allowed, _ = handler._require_auth("/api/auth/login", "POST")
        self.assertFalse(allowed)
        self.assertEqual(handler.responses[-1][1], 403)

    def test_readonly_user_can_logout(self):
        handler = self.handler({"id": 4, "role": "user", "assigned_devices": ["192.168.1.9"]})
        with patch.dict(os.environ, {"BASTION_ALLOWED_HOSTS": "192.168.1.10:8080"}):
            allowed, _ = handler._require_auth("/api/auth/logout", "POST")
        self.assertTrue(allowed)

    def test_same_origin_from_dns_rebinding_host_is_rejected(self):
        handler = self.handler({"id": 1, "role": "admin"})
        handler.headers.replace_header("Host", "attacker.example:8080")
        handler.headers.replace_header("Origin", "http://attacker.example:8080")
        with patch.dict(os.environ, {"BASTION_ALLOWED_HOSTS": ""}):
            allowed, _ = handler._require_auth("/api/settings", "POST")
        self.assertFalse(allowed)
        self.assertEqual(handler.responses[-1][1], 403)

    def test_configured_reverse_proxy_host_is_allowed(self):
        handler = self.handler({"id": 1, "role": "admin"})
        handler.headers.replace_header("Host", "bastion.example.test")
        handler.headers.replace_header("Origin", "http://bastion.example.test")
        with patch.dict(os.environ, {"BASTION_ALLOWED_HOSTS": "bastion.example.test"}):
            allowed, _ = handler._require_auth("/api/settings", "POST")
        self.assertTrue(allowed)

    def test_cookie_secure_flag_is_configurable_for_tls_deployments(self):
        handler = self.handler({"id": 1, "role": "admin"})
        manager = Mock(session_ttl_sec=3600, create_session_cookie_value=lambda _user: "signed")
        handler._get_auth_manager = lambda: manager
        with patch.dict(os.environ, {"BASTION_COOKIE_SECURE": "1"}):
            self.assertIn("; Secure", handler._set_session_cookie({"id": 1}))
            self.assertIn("; Secure", handler._clear_session_cookie())
        with patch.dict(os.environ, {"BASTION_COOKIE_SECURE": "0"}):
            self.assertNotIn("; Secure", handler._set_session_cookie({"id": 1}))


if __name__ == "__main__":
    unittest.main()
