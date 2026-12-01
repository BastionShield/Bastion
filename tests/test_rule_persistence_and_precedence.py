"""Restart persistence of custom rules, and user policy versus built-in protected domains."""
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import Mock, patch

from bastion import Bastion
from core.guards import Guards
from web.app import BastionDashboardHandler

CLIENT_IP = "192.168.1.50"


class _BastionTestCase(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        self.data_dir = Path(self._tmp.name)
        for name in ("bastion_app", "warden_app"):
            patcher = patch.object(BastionDashboardHandler, name, None, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = self.start_bastion()

    def start_bastion(self):
        return Bastion(data_dir=str(self.data_dir), port=15353)

    def create_group(self, name):
        self.assertTrue(self.app.client_manager.create_group(name)[0])
        with self.app.client_manager._lock:
            return self.app.client_manager.resolve_group_id_locked(name)

    def save_rule(self, pattern, action, group_ids=(1,)):
        """Save through the same code path the dashboard uses."""
        handler = BastionDashboardHandler.__new__(BastionDashboardHandler)
        ok, result = handler._set_custom_rule_entry(pattern, rule_action=action, group_ids=list(group_ids))
        self.assertTrue(ok, result)

    def evaluate(self, domain, groups=(1,), ai_verdict=None):
        return self.app.resolver.policy_engine.evaluate_query_policy(
            norm_ip=CLIENT_IP, domain=domain, qtype="A", active_group_ids=set(groups),
            group_names_by_id={gid: f"Group {gid}" for gid in groups},
            ai_enabled=ai_verdict is not None,
            get_cached_verdict_fn=(lambda _domain: ai_verdict) if ai_verdict else None,
        )


class RestartPersistenceTests(_BastionTestCase):
    def test_saved_rules_are_enforced_after_restart_without_a_dashboard_visit(self):
        kids = self.create_group("Kids")
        self.save_rule("blocked.example", "block")
        self.save_rule("kids-blocked.example", "block", [kids])
        self.save_rule("*.wild.example", "block")
        self.save_rule(r"^ads[0-9]+\.example$", "block")
        self.save_rule("shared.example", "block")
        self.save_rule("allowed.shared.example", "allow", [kids])
        never_block = self.data_dir / "never_block.txt"
        before = never_block.read_bytes()

        self.app = self.start_bastion()

        for domain in ("blocked.example", "a.wild.example", "ads42.example", "shared.example"):
            self.assertEqual(self.evaluate(domain)[0], "sinkhole", domain)
        self.assertEqual(self.evaluate("kids-blocked.example", {1, kids})[0], "sinkhole")
        self.assertEqual(self.evaluate("kids-blocked.example")[0], "forward")
        self.assertEqual(self.evaluate("allowed.shared.example", {1, kids})[:2], ("forward", "guard"))
        self.assertEqual(self.evaluate("allowed.shared.example")[0], "sinkhole")
        self.assertEqual(never_block.read_bytes(), before)


class SavedRuleLoaderTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.tmp = Path(self._tmp.name)
        self.guards = Guards(never_block_path=str(self.tmp / "never_block.txt"))
        self.db = str(self.tmp / "cache.db")

    def test_missing_database_or_table_loads_nothing_and_creates_nothing(self):
        self.assertEqual(self.guards.load_saved_rules(self.db), 0)
        self.assertFalse(Path(self.db).exists())
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("CREATE TABLE meta (key TEXT)")
        self.assertEqual(self.guards.load_saved_rules(self.db), 0)

    def test_older_schema_rows_are_merged_and_unknown_groups_fall_back_to_all(self):
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("CREATE TABLE whitelist_entries (pattern TEXT, rule_action TEXT, group_id INTEGER)")
            conn.executemany("INSERT INTO whitelist_entries VALUES (?, 'block', ?)",
                             [("multi.example", 2), ("multi.example", 3), ("orphan.example", 99)])
        count = self.guards.load_saved_rules(self.db, resolve_group_id=lambda g: g if g in (1, 2, 3) else None)
        self.assertEqual(count, 2)
        for gid in (2, 3):
            self.assertTrue(self.guards.match_custom_block_only("multi.example", {gid})[0])
        self.assertFalse(self.guards.match_custom_block_only("multi.example", {1})[0])
        self.assertTrue(self.guards.match_custom_block_only("orphan.example", {1})[0])


class BuiltinProtectionPrecedenceTests(_BastionTestCase):
    def test_group_dns_lock_applies_to_builtin_domains(self):
        self.app.client_manager.set_group_killswitch(1, True)
        for domain in ("google.com", "www.apple.com", "amazon.com"):
            self.assertEqual(self.evaluate(domain)[2], "DNS Lock", domain)

    def test_user_allow_still_overrides_dns_lock(self):
        self.save_rule("google.com", "allow")
        self.app.client_manager.set_group_killswitch(1, True)
        self.assertEqual(self.evaluate("www.google.com")[:2], ("forward", "guard"))

    def test_block_all_override_applies_to_builtin_domains(self):
        engine = self.app.resolver.policy_engine
        with patch.object(engine, "_classify_active_overrides_fast",
                          return_value=(None, None, {"target_label": "client"})):
            self.assertEqual(self.evaluate("google.com")[2], "DNS Lock")

    def test_custom_block_applies_to_builtin_domains(self):
        self.save_rule("amazon.com", "block")
        self.assertEqual(self.evaluate("www.amazon.com")[2], "Custom Block")

    def test_service_blocks_apply_to_builtin_domains(self):
        self.app.client_manager.update_group_services(1, "gemini", True)
        self.assertEqual(self.evaluate("gemini.google.com")[0], "sinkhole")
        self.assertEqual(self.evaluate("www.google.com")[:2], ("forward", "guard"))

    def test_feeds_and_ai_verdicts_never_block_builtin_domains(self):
        engine = self.app.resolver.policy_engine
        verdict = {"category": "malware", "enabled": 1}
        with patch.object(engine.blocklist_manager, "get_block_source", return_value="feed"):
            self.assertEqual(self.evaluate("www.google.com")[:2], ("forward", "guard"))
            self.assertEqual(self.evaluate("ordinary.example")[0], "sinkhole")
        self.assertEqual(self.evaluate("www.google.com", ai_verdict=verdict)[:2], ("forward", "guard"))
        self.assertEqual(self.evaluate("ordinary.example", ai_verdict=verdict)[1], "block_ai")

    def test_strict_subnet_never_blocks_builtin_domains(self):
        engine = self.app.resolver.policy_engine
        policy = {"policy_mode": "strict_block", "label": "IoT"}
        with patch.object(engine.subnet_policy_engine, "match_ip", return_value=policy):
            self.assertEqual(self.evaluate("www.google.com")[:2], ("forward", "guard"))
            self.assertEqual(self.evaluate("never-seen-before.example")[0], "sinkhole")

    def test_tunneling_guard_does_not_inspect_builtin_domains(self):
        engine = self.app.resolver.policy_engine
        detector = Mock()
        detector.enterprise_manager.config = {"tunneling_enabled": True}
        detector.inspect_query.return_value = None
        with patch.object(engine, "tunneling_detector", detector):
            self.evaluate("long-token.googleapis.com")
            detector.inspect_query.assert_not_called()
            self.evaluate("long-token.example")
            detector.inspect_query.assert_called_once()

    def test_other_callers_still_treat_builtin_domains_as_protected(self):
        self.assertTrue(self.app.guards.is_protected("www.google.com"))
        self.assertFalse(self.app.guards.is_protected("ordinary.example"))


if __name__ == "__main__":
    unittest.main()
