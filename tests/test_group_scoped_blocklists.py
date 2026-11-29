"""Regression tests for staged group-scoped Shield feeds."""
import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import core.blocklists as blocklists
from core.blocklists import BlocklistManager


class GroupScopedBlocklistTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.db_path = self.root / "data" / "cache.db"
        self.db_path.parent.mkdir(parents=True)
        self.scheduler_patch = patch.object(BlocklistManager, "_start_auto_update_scheduler", lambda _self: None)
        self.scheduler_patch.start()
        with blocklists._SHIELD_LOCK:
            blocklists._SHIELD_STATE.clear()
            blocklists._SHIELD_STATE.update({
                "updating": False, "status": "idle", "status_label": "Idle", "status_detail": "",
                "current_source": "", "sources_done": 0, "sources_total": 0, "rules_parsed": 0,
                "previous_rules": None, "added_rules": None, "removed_rules": None,
                "unchanged_rules": None, "last_completed": None, "last_error": None,
                "warnings": [], "logs": [], "pending_changes": 0, "pending_feed_ids": set(),
                "pending_changes_by_feed": {}, "pending_unattributed_changes": 0,
                "pending_added_feed_ids": set(), "rerun_requested": False,
            })

    def tearDown(self):
        self.scheduler_patch.stop()
        self.tmp.cleanup()

    def manager(self):
        return BlocklistManager(str(self.db_path))

    def add_feed(self, manager, name, url, target_groups=(1,), enabled=1):
        with manager._get_conn() as conn:
            with conn:
                cur = conn.execute(
                    "INSERT INTO blocklist_sources (name,url,enabled,category,description,source_badge,is_builtin,rule_count,domain_count,last_updated,last_synced_at,last_error) "
                    "VALUES (?, ?, ?, 'Custom', '', 'Custom URL', 0, 0, 0, 0, 0, '')",
                    (name, url, enabled),
                )
                feed_id = int(cur.lastrowid)
                conn.executemany(
                    "INSERT INTO blocklist_source_groups (source_id, group_id) VALUES (?, ?)",
                    [(feed_id, int(gid)) for gid in target_groups],
                )
        return feed_id

    def set_memory_snapshot(self, manager, feed_sets):
        union = set()
        for _name, _groups, domains in feed_sets:
            union.update(domains)
        manager._atomic_swap_shield_state(union, feed_sets)

    def test_existing_feeds_migrate_to_all_and_keep_cache(self):
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.db_path) as conn:
            conn.execute(
                "CREATE TABLE blocklist_sources (id INTEGER PRIMARY KEY, name TEXT, url TEXT, enabled INTEGER)"
            )
            conn.execute(
                "INSERT INTO blocklist_sources (id,name,url,enabled) VALUES (7,'Legacy Feed','https://feeds.example/hosts',1)"
            )
        feed_dir = self.root / "cache" / "feeds"
        feed_dir.mkdir(parents=True)
        (feed_dir / "feed_7.domains").write_text("legacy.example\n", encoding="utf-8")
        (feed_dir / "feed_7.meta.json").write_text(json.dumps({"url": "https://feeds.example/hosts"}), encoding="utf-8")

        manager = self.manager()
        manager._init_db()
        with manager._get_conn() as conn:
            self.assertEqual(
                [tuple(row) for row in conn.execute("SELECT source_id,group_id FROM blocklist_source_groups")],
                [(7, 1)],
            )
        with manager._get_shield_conn() as conn:
            self.assertEqual(
                [tuple(row) for row in conn.execute("SELECT source_id,group_id FROM shield_active_feed_groups")],
                [(7, 1)],
            )
        self.assertEqual(manager.get_block_source("legacy.example", {42}), "Legacy Feed")
        self.assertTrue((Path(manager.active_feed_cache_dir) / "legacy" / "feed_7.domains").exists())

    def test_staged_target_change_is_reconciled_after_restart(self):
        manager = self.manager()
        fid = self.add_feed(manager, "Restarted Scope", "https://feeds.example/restart")
        self.set_memory_snapshot(manager, [("Restarted Scope", frozenset({1}), {"restart.example"})])
        ok, _result = manager.set_source_groups_staged(fid, [2], [1, 2])
        self.assertTrue(ok)
        restarted = BlocklistManager(str(self.db_path))
        feed = next(s for s in restarted.get_sources() if s["id"] == fid)
        self.assertTrue(feed["pending_sync"])
        self.assertGreater(BlocklistManager.get_update_status()["pending_changes"], 0)

    def test_selection_validation_defaults_empty_to_all_and_normalizes_all(self):
        manager = self.manager()
        fid = self.add_feed(manager, "Scoped", "https://feeds.example/scoped")
        ok, result = manager.set_source_groups_staged(fid, [2], [1, 2, 3])
        self.assertTrue(ok)
        self.assertEqual(result["group_ids"], [2])
        ok, error = manager.set_source_groups_staged(fid, [999], [1, 2, 3])
        self.assertFalse(ok)
        self.assertIn("no longer exists", error)
        ok, result = manager.set_source_groups_staged(fid, [], [1, 2, 3])
        self.assertTrue(ok)
        self.assertEqual(result["group_ids"], [1])
        ok, result = manager.set_source_groups_staged(fid, [2, 1, 3], [1, 2, 3])
        self.assertTrue(ok)
        self.assertEqual(result["group_ids"], [1])

    def test_group_memberships_receive_union_and_overlap_is_deduplicated(self):
        manager = self.manager()
        feed_sets = [
            ("Group Two Feed", frozenset({2}), {"shared.example", "two.example"}),
            ("Group Three Feed", frozenset({3}), {"shared.example", "three.example"}),
        ]
        self.set_memory_snapshot(manager, feed_sets)
        self.assertEqual(manager.get_total_rules(), 3)
        self.assertEqual(manager.get_block_source("two.example", {2}), "Group Two Feed")
        self.assertIsNone(manager.get_block_source("two.example", {3}))
        self.assertEqual(manager.get_block_source("three.example", {2, 3}), "Group Three Feed")
        self.assertEqual(manager.get_block_source("shared.example", {2}), "Group Two Feed")
        self.assertEqual(manager.get_block_source("shared.example", {3}), "Group Three Feed")
        self.assertIsNone(manager.get_block_source("shared.example", {4}))

    def test_all_scope_applies_even_when_client_has_only_custom_group(self):
        manager = self.manager()
        self.set_memory_snapshot(manager, [("Global", frozenset({1}), {"global.example"})])
        self.assertEqual(manager.get_block_source("global.example", {99}), "Global")

    def test_feed_named_shield_blocklist_is_not_confused_with_no_match(self):
        manager = self.manager()
        self.set_memory_snapshot(manager, [("Shield Blocklist", frozenset({2}), {"scoped.example"})])
        self.assertEqual(manager.get_block_source("scoped.example", {2}), "Shield Blocklist")
        self.assertIsNone(manager.get_block_source("scoped.example", {3}))

    def test_context_free_is_blocked_checks_all_target_groups(self):
        manager = self.manager()
        self.set_memory_snapshot(manager, [("Group Feed", frozenset({2}), {"group-only.example"})])
        self.assertTrue(manager.is_blocked("group-only.example"))
        self.assertIsNone(manager.get_block_source("group-only.example", {3}))

    def test_group_target_edit_is_staged_until_successful_sync(self):
        manager = self.manager()
        fid = self.add_feed(manager, "Initially Global", "https://feeds.example/global")
        self.set_memory_snapshot(manager, [("Initially Global", frozenset({1}), {"scope.example"})])
        ok, _result = manager.set_source_groups_staged(fid, [2], [1, 2])
        self.assertTrue(ok)
        self.assertEqual(manager.get_block_source("scope.example", {7}), "Initially Global")
        self.assertTrue(next(s for s in manager.get_sources() if s["id"] == fid)["pending_sync"])

    def test_group_delete_falls_back_to_all_and_surfaces_pending_change(self):
        manager = self.manager()
        fid = self.add_feed(manager, "Only Custom", "https://feeds.example/custom", target_groups=(2,))
        changes = manager.remove_group_from_staged_assignments(2, [1])
        self.assertEqual(changes, [{"feed_id": fid, "fallback_to_all": True, "pending_sync": True}])
        feed = next(s for s in manager.get_sources() if s["id"] == fid)
        self.assertEqual(feed["target_group_ids"], [1])
        self.assertTrue(feed["pending_sync"])
        self.assertGreater(BlocklistManager.get_update_status()["pending_changes"], 0)

    def test_disabled_feed_scope_change_does_not_require_sync(self):
        manager = self.manager()
        fid = self.add_feed(
            manager, "Disabled Feed", "https://feeds.example/disabled", target_groups=(1,), enabled=0
        )
        ok, result = manager.set_source_groups_staged(fid, [2], [1, 2])
        self.assertTrue(ok)
        self.assertTrue(result["changed"])
        self.assertFalse(result["pending_sync"])
        feed = next(s for s in manager.get_sources() if s["id"] == fid)
        self.assertEqual(feed["target_group_ids"], [2])
        self.assertFalse(feed["pending_sync"])
        restarted = BlocklistManager(str(self.db_path))
        restarted_feed = next(s for s in restarted.get_sources() if s["id"] == fid)
        self.assertFalse(restarted_feed["pending_sync"])

    def test_deleting_group_from_disabled_feed_does_not_require_sync(self):
        manager = self.manager()
        fid = self.add_feed(
            manager, "Disabled Scoped Feed", "https://feeds.example/disabled-scoped",
            target_groups=(2,), enabled=0,
        )
        changes = manager.remove_group_from_staged_assignments(2, [1])
        self.assertEqual(
            changes,
            [{"feed_id": fid, "fallback_to_all": True, "pending_sync": False}],
        )
        feed = next(s for s in manager.get_sources() if s["id"] == fid)
        self.assertFalse(feed["pending_sync"])

    def test_successful_sync_activates_group_scoped_feed_and_cache_generation(self):
        manager = self.manager()
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=0")
        fid = self.add_feed(manager, "Group Feed", "https://feeds.example/group", target_groups=(2,))
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=1 WHERE id=?", (fid,))

        def fetch(source, _force):
            return {
                "id": int(source["id"]), "name": source["name"], "name_updated": False,
                "url": source["url"], "domains": {"blocked.example"}, "count": 1,
                "elapsed": 0.01, "from_cache": False,
            }

        with patch.object(manager, "_load_or_fetch_single_feed", side_effect=fetch):
            manager.update_lists()
        self.assertEqual(manager.get_block_source("blocked.example", {2}), "Group Feed")
        self.assertIsNone(manager.get_block_source("blocked.example", {3}))
        with manager._get_shield_conn() as conn:
            self.assertEqual(
                [tuple(row) for row in conn.execute("SELECT source_id,group_id FROM shield_active_feed_groups")],
                [(fid, 2)],
            )
            generation = conn.execute(
                "SELECT value FROM dns_settings WHERE key='blocklist_active_generation'"
            ).fetchone()[0]
        self.assertTrue((Path(manager.active_feed_cache_dir) / generation / f"feed_{fid}.domains").exists())

    def test_failed_partial_sync_keeps_previous_snapshot_and_restart_cache(self):
        manager = self.manager()
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=0")
        old_id = self.add_feed(manager, "Old Active", "https://feeds.example/old", target_groups=(2,), enabled=1)
        failed_id = self.add_feed(manager, "Fails", "https://feeds.example/fails", target_groups=(2,), enabled=1)
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=0 WHERE id=?", (failed_id,))
                conn.execute("UPDATE blocklist_sources SET enabled=1 WHERE id=?", (old_id,))
        generation = "previous-good"
        manager._save_feed_cache(old_id, "https://feeds.example/old", "Old Active", {"old.example"}, active=True, generation=generation)
        manager._atomic_swap_shield_state(
            {"old.example"}, [("Old Active", frozenset({2}), {"old.example"})],
            feeds_snapshot=[{"id": old_id, "name": "Old Active", "url": "https://feeds.example/old", "enabled": 1}],
            active_feed_groups={old_id: {2}}, active_cache_generation=generation,
        )
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=1 WHERE id=?", (failed_id,))

        def partial_fetch(source, _force):
            if int(source["id"]) == failed_id:
                raise OSError("upstream unavailable")
            manager._save_feed_cache(old_id, source["url"], source["name"], {"new.example"})
            return {
                "id": old_id, "name": "Old Active", "name_updated": False,
                "url": source["url"], "domains": {"new.example"}, "count": 1,
                "elapsed": 0.01, "from_cache": False,
            }

        with patch.object(manager, "_load_or_fetch_single_feed", side_effect=partial_fetch):
            with self.assertRaisesRegex(RuntimeError, "active Shield snapshot was kept"):
                manager.update_lists()
        with manager._get_shield_conn() as conn:
            current_generation = conn.execute(
                "SELECT value FROM dns_settings WHERE key='blocklist_active_generation'"
            ).fetchone()[0]
        self.assertEqual(current_generation, generation)
        self.assertEqual(manager.get_block_source("old.example", {2}), "Old Active")
        self.assertIsNone(manager.get_block_source("new.example", {2}))
        BlocklistManager.invalidate_mem_cache()
        manager._ensure_mem_cache()
        self.assertEqual(manager.get_block_source("old.example", {2}), "Old Active")
        self.assertIsNone(manager.get_block_source("new.example", {2}))

    def test_active_snapshot_write_failure_does_not_publish_incomplete_generation(self):
        manager = self.manager()
        with manager._get_conn() as conn:
            with conn:
                conn.execute("UPDATE blocklist_sources SET enabled=0")
        fid = self.add_feed(manager, "Stable Feed", "https://feeds.example/stable", target_groups=(2,))
        old_generation = "old-complete"
        manager._save_feed_cache(
            fid, "https://feeds.example/stable", "Stable Feed", {"old.example"},
            active=True, generation=old_generation,
        )
        manager._atomic_swap_shield_state(
            {"old.example"}, [("Stable Feed", frozenset({2}), {"old.example"})],
            feeds_snapshot=[{"id": fid, "name": "Stable Feed", "url": "https://feeds.example/stable", "enabled": 1}],
            active_feed_groups={fid: {2}}, active_cache_generation=old_generation,
        )

        def fetch(source, _force):
            return {
                "id": int(source["id"]), "name": source["name"], "name_updated": False,
                "url": source["url"], "domains": {"new.example"}, "count": 1,
                "elapsed": 0.01, "from_cache": False,
            }

        original_save = manager._save_feed_cache

        def fail_active_cache(*args, **kwargs):
            if kwargs.get("active"):
                return False
            return original_save(*args, **kwargs)

        with patch.object(manager, "_load_or_fetch_single_feed", side_effect=fetch):
            with patch.object(manager, "_save_feed_cache", side_effect=fail_active_cache):
                with self.assertRaisesRegex(RuntimeError, "previous Shield snapshot remains active"):
                    manager.update_lists()
        with manager._get_shield_conn() as conn:
            generation = conn.execute(
                "SELECT value FROM dns_settings WHERE key='blocklist_active_generation'"
            ).fetchone()[0]
        self.assertEqual(generation, old_generation)
        self.assertEqual(manager.get_block_source("old.example", {2}), "Stable Feed")
        self.assertIsNone(manager.get_block_source("new.example", {2}))


if __name__ == "__main__":
    unittest.main()
