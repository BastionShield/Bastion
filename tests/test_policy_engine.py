"""Focused policy and emergency-lock tests using temporary SQLite databases."""
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from core.policy_engine import PolicyEngine
from core.resolver import Resolver
import dns.rdatatype


class PolicyPrecedenceTests(unittest.TestCase):
    def setUp(self):
        self.engine = PolicyEngine.__new__(PolicyEngine)
        self.engine._classify_active_overrides_fast = Mock(return_value=(None, None, None))
        self.engine.guards = Mock()
        self.engine.guards.match_custom_allow_only.return_value = (False, None)
        self.engine.guards.match_custom_block_only.return_value = (False, None)
        self.engine.guards.is_protected.return_value = False
        self.engine.guards.is_builtin_protected.return_value = False
        self.engine.client_manager = None
        self.engine.tunneling_detector = None
        self.engine.subnet_policy_engine = None
        self.engine.blocklist_manager = Mock()
        self.engine.blocklist_manager.get_block_source.return_value = None

    def evaluate(self, domain="example.test"):
        return self.engine.evaluate_query_policy(
            norm_ip="192.168.1.5", domain=domain, qtype="A", active_group_ids={1},
            group_names_by_id={1: "All"}, ai_enabled=False, get_cached_verdict_fn=None,
        )

    def test_emergency_quarantine_precedes_bypass(self):
        self.engine._classify_active_overrides_fast.return_value = (
            {"reason": "quarantine"}, {"reason": "bypass"}, None
        )
        self.assertEqual(self.evaluate()[2], "Emergency Auto-Quarantine")

    def test_active_bypass_precedes_custom_block_and_shield(self):
        self.engine._classify_active_overrides_fast.return_value = (
            None, {"reason": "temporary"}, None
        )
        self.engine.guards.match_custom_block_only.return_value = (True, "custom")
        self.engine.blocklist_manager.get_block_source.return_value = "feed"
        self.assertEqual(self.evaluate()[0:2], ("forward", "allow"))

    def test_custom_block_precedes_shield(self):
        self.engine.guards.match_custom_block_only.return_value = (True, "custom")
        self.engine.blocklist_manager.get_block_source.return_value = "feed"
        self.assertEqual(self.evaluate()[3], "custom")

    def test_custom_allow_precedes_tunneling_and_block_all(self):
        self.engine.guards.match_custom_allow_only.return_value = (True, "allow")
        self.engine._classify_active_overrides_fast.return_value = (None, None, {"target_label": "client"})
        detector = Mock()
        detector.enterprise_manager.config = {"tunneling_enabled": True}
        detector.inspect_query.return_value = {"entropy": 4.2, "sub_length": 50}
        self.engine.tunneling_detector = detector
        decision = self.evaluate()
        self.assertEqual(decision[:3], ("forward", "guard", "Protected"))
        detector.inspect_query.assert_not_called()

    def test_tunneling_guard_precedes_block_all(self):
        self.engine._classify_active_overrides_fast.return_value = (None, None, {"target_label": "client"})
        detector = Mock()
        detector.enterprise_manager.config = {"tunneling_enabled": True}
        detector.inspect_query.return_value = {"entropy": 4.2, "sub_length": 50}
        self.engine.tunneling_detector = detector
        decision = self.evaluate()
        self.assertEqual(decision[2], "DNS Tunneling")

    def test_block_all_precedes_service_and_shield_blocks(self):
        self.engine._classify_active_overrides_fast.return_value = (None, None, {"target_label": "client"})
        self.engine.client_manager = Mock()
        self.engine.client_manager.check_killswitch_for_groups.return_value = (False, None)
        self.engine.client_manager.match_blocked_service.return_value = ("YouTube", "Group")
        self.engine.blocklist_manager.get_block_source.return_value = "feed"
        decision = self.evaluate()
        self.assertEqual(decision[2], "DNS Lock")
        self.engine.client_manager.match_blocked_service.assert_not_called()

    def test_service_block_precedes_shield_block(self):
        self.engine.client_manager = Mock()
        self.engine.client_manager.check_killswitch_for_groups.return_value = (False, None)
        self.engine.client_manager.match_blocked_service.return_value = ("YouTube", "Group")
        self.engine.blocklist_manager.get_block_source.return_value = "feed"
        self.assertEqual(self.evaluate()[2], "Service (YouTube)")
        self.engine.blocklist_manager.get_block_source.assert_not_called()

    def test_shield_block_precedes_ai_verdict(self):
        self.engine.blocklist_manager.get_block_source.return_value = "feed"
        get_verdict = Mock(return_value={"category": "malware", "enabled": 1})
        result = self.engine.evaluate_query_policy(
            norm_ip="192.168.1.5", domain="example.test", qtype="A", active_group_ids={1},
            group_names_by_id={1: "All"}, ai_enabled=True, get_cached_verdict_fn=get_verdict,
        )
        self.assertEqual(result[2], "Ad/Tracker")
        get_verdict.assert_not_called()

    def test_shield_lookup_receives_all_client_group_memberships(self):
        groups = {2, 3}
        self.engine.blocklist_manager.get_block_source.return_value = "Group Feed"
        result = self.engine.evaluate_query_policy(
            norm_ip="192.168.1.5", domain="example.test", qtype="A", active_group_ids=groups,
            group_names_by_id={2: "IoT", 3: "Trusted"}, ai_enabled=False, get_cached_verdict_fn=None,
        )
        self.assertEqual(result[3], "Group Feed")
        self.engine.blocklist_manager.get_block_source.assert_called_once_with(
            "example.test", active_group_ids=groups
        )


class EmergencyLockTests(unittest.TestCase):
    def test_lock_expires_at_deadline_and_persists_in_temp_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            engine = PolicyEngine(
                guards=None, blocklist_manager=None,
                cache_db_path=str(Path(tmp) / "cache.db"),
                shield_db_path=str(Path(tmp) / "shield.db"),
            )
            with patch("core.policy_engine.time.time", return_value=1000.0):
                enabled = engine.enable_emergency_lock()
            self.assertTrue(enabled["active"])
            self.assertEqual(enabled["expires_at"], 1900.0)
            with patch("core.policy_engine.time.time", return_value=1900.0):
                self.assertTrue(engine.expire_emergency_lock_if_needed())
                self.assertFalse(engine.is_emergency_lock_active())

    def test_emergency_management_exempts_loopback_and_local_reverse_dns(self):
        resolver = Resolver.__new__(Resolver)
        resolver.dns_settings = {"conditional_enabled": False}
        resolver._conditional_target = None
        self.assertTrue(resolver._is_emergency_management_query("127.0.0.1", "example.test", dns.rdatatype.A))
        self.assertTrue(resolver._is_emergency_management_query(
            "192.168.1.5", "5.1.168.192.in-addr.arpa", dns.rdatatype.PTR
        ))
        self.assertFalse(resolver._is_emergency_management_query("192.168.1.5", "example.test", dns.rdatatype.A))


if __name__ == "__main__":
    unittest.main()
