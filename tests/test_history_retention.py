import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing

from core import history_retention as hr
from core.action_utils import query_action_status
from core.cache import Cache
from core.telemetry_engine import TelemetryEngine

DAY = 86400


class HistoryRetentionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = os.path.join(self.tmp.name, "cache.db")
        Cache(db_path=self.db)
        self.original = (hr.BATCH_SIZE, hr.BATCH_PAUSE_SECONDS, hr.DEFAULT_MAX_RECORDS, hr.RECORD_CHOICES)
        self.addCleanup(self.restore)
        hr.BATCH_SIZE, hr.BATCH_PAUSE_SECONDS = 7, 0

    def restore(self):
        hr.BATCH_SIZE, hr.BATCH_PAUSE_SECONDS, hr.DEFAULT_MAX_RECORDS, hr.RECORD_CHOICES = self.original

    def small_limits(self):
        """Let a test use a record limit small enough to reach."""
        hr.RECORD_CHOICES = (20, 50, 1000)
        hr.DEFAULT_MAX_RECORDS = 1000

    def add(self, count, age_seconds, client="192.168.1.10", domain="example.com", detail="allow"):
        stamp = time.time() - age_seconds
        rows = [(stamp + i * 0.001, client, domain, "A", query_action_status(detail), "x", "-", detail)
                for i in range(count)]
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.executemany(
                "INSERT INTO query_history (timestamp, client_ip, domain, qtype, action, category, blocklist, action_detail)"
                " VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)

    def count(self, where="1"):
        with closing(sqlite3.connect(self.db)) as conn:
            return conn.execute(f"SELECT COUNT(*) FROM query_history WHERE {where}").fetchone()[0]

    def telemetry(self):
        engine = TelemetryEngine(cache_db_path=self.db, shield_db_path=os.path.join(self.tmp.name, "shield.db"))
        engine.seed_telemetry_from_db()
        return engine

    @staticmethod
    def totals(engine):
        snap = engine._build_live_telemetry_snapshot()
        snap["recent_queries"] = [(r["timestamp"], r["domain"]) for r in snap["recent_queries"]]
        snap["action_counts"] = {k: v for k, v in snap["action_counts"].items() if v}
        return snap

    def test_new_install_uses_defaults_and_needs_no_approval(self):
        retention = hr.HistoryRetention(self.db)
        self.assertEqual((retention.max_age_days, retention.max_records), (30, 1_000_000))
        self.assertTrue(retention.approved)

    def test_age_limit_deletes_only_old_records(self):
        retention = hr.HistoryRetention(self.db)
        self.add(25, 31 * DAY)
        self.add(10, 29 * DAY)
        self.assertEqual(retention.run_once(), 25)
        self.assertEqual(self.count(), 10)

    def test_record_limit_removes_the_oldest_first(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        retention.apply(30, 20)
        self.add(15, 3 * DAY, domain="old.example")
        self.add(20, 60, domain="new.example")
        self.assertEqual(retention.run_once(), 15)
        self.assertEqual(self.count("domain = 'new.example'"), 20)
        self.assertEqual(self.count("domain = 'old.example'"), 0)

    def test_whichever_limit_is_reached_first_applies(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        retention.apply(7, 50)
        self.add(30, 8 * DAY)      # too old
        self.add(65, 60)           # 15 over the record limit
        self.assertEqual(retention.run_once(), 45)
        self.assertEqual(self.count(), 50)

    def test_existing_history_over_the_defaults_waits_for_approval(self):
        self.add(12, 40 * DAY)
        self.add(3, 60)
        retention = hr.HistoryRetention(self.db)
        self.assertFalse(retention.approved)
        self.assertEqual(retention.run_once(), 0)
        self.assertEqual(self.count(), 15)
        status = retention.status()
        self.assertTrue(status["pending_approval"])
        self.assertEqual(status["waiting_delete_count"], 12)
        # The wait survives a restart.
        self.assertFalse(hr.HistoryRetention(self.db).approved)

        with self.assertRaises(hr.ConfirmationRequired) as caught:
            retention.apply(30, 1_000_000)
        self.assertEqual(caught.exception.would_delete, 12)
        self.assertFalse(retention.approved)
        retention.apply(30, 1_000_000, confirm_delete=True)
        self.assertEqual(retention.run_once(), 12)
        self.assertTrue(hr.HistoryRetention(self.db).approved)

    def test_raising_a_pending_limit_so_nothing_is_deleted_needs_no_confirmation(self):
        self.add(5, 40 * DAY)
        retention = hr.HistoryRetention(self.db)
        retention.apply(90, 1_000_000)
        self.assertTrue(retention.approved)
        self.assertEqual(retention.run_once(), 0)

    def test_lowering_a_limit_needs_confirmation_when_records_would_go(self):
        retention = hr.HistoryRetention(self.db)
        self.add(9, 10 * DAY)
        self.assertEqual(retention.preview(7, 1_000_000), {"would_delete": 9, "needs_confirmation": True})
        for not_confirmed in (False, "true", 1, None):
            with self.assertRaises(hr.ConfirmationRequired):
                retention.apply(7, 1_000_000, confirm_delete=not_confirmed)
        self.assertEqual(retention.max_age_days, 30)
        self.assertEqual(retention.run_once(), 0)
        retention.apply(7, 1_000_000, confirm_delete=True)
        self.assertEqual(retention.run_once(), 9)

    def test_unlimited_and_unlisted_values_are_rejected(self):
        retention = hr.HistoryRetention(self.db)
        for age, records in ((0, 1_000_000), (-1, 1_000_000), (None, 1_000_000), (3650, 1_000_000),
                             (True, 1_000_000), (30.0, 1_000_000), ("30", 1_000_000),
                             (30, 0), (30, None), (30, 10**12), (30, 99_999), (30, "100000")):
            with self.subTest(age=age, records=records), self.assertRaises(ValueError):
                retention.apply(age, records, confirm_delete=True)
        self.assertEqual((retention.max_age_days, retention.max_records), (30, 1_000_000))

    def test_invalid_stored_limits_delete_nothing(self):
        hr.HistoryRetention(self.db)
        with closing(sqlite3.connect(self.db)) as conn, conn:
            conn.execute("UPDATE history_settings SET value = '0' WHERE key = 'max_age_days'")
        self.add(5, 400 * DAY)
        retention = hr.HistoryRetention(self.db)
        self.assertFalse(retention.approved)
        self.assertEqual(retention.run_once(), 0)
        self.assertEqual(self.count(), 5)

    def test_totals_after_a_purge_match_a_restart(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        # Old records, some of which are the only ones for a client or a domain.
        self.add(30, 20 * DAY, client="192.168.1.50", domain="gone.example", detail="block_ai")
        self.add(12, 19 * DAY, client="192.168.1.10", domain="Ads.Example", detail="block_static")
        self.add(8, 18 * DAY, client="::ffff:192.168.1.11", domain="shared.example", detail="guard")
        self.add(6, 120, client="192.168.1.10", domain="ads.example", detail="block_static")
        self.add(14, 90, client="192.168.1.11", domain="shared.example")
        engine = self.telemetry()
        retention.telemetry_engine = engine
        self.assertEqual(engine.top_blocked_domain["domain"], "gone.example")

        retention.apply(30, 20, confirm_delete=True)
        self.assertEqual(retention.run_once(), 50)

        self.assertEqual(self.totals(engine), self.totals(self.telemetry()))
        self.assertEqual(engine.top_blocked_domain, {"domain": "ads.example", "count": 6})
        self.assertNotIn("192.168.1.50", engine.client_counts)
        self.assertNotIn("gone.example", engine.domain_action_counts)

    def test_age_purge_removes_old_rows_from_the_live_list(self):
        retention = hr.HistoryRetention(self.db)
        self.add(4, 2 * DAY, domain="old.example")
        self.add(3, 60, domain="new.example")
        engine = self.telemetry()
        retention.telemetry_engine = engine
        retention.apply(1, 1_000_000, confirm_delete=True)
        retention.run_once()
        self.assertEqual({r["domain"] for r in engine.recent_queries}, {"new.example"})
        self.assertEqual(self.totals(engine), self.totals(self.telemetry()))

    def test_only_the_record_limit_marks_today_as_cut_short(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        self.add(5, 40 * DAY)
        retention.run_once()
        self.assertEqual(retention.cap_cut_ts, 0)
        retention.apply(30, 20)
        self.add(30, 60)
        retention.run_once()
        self.assertGreater(retention.cap_cut_ts, time.time() - 120)
        self.assertEqual(hr.HistoryRetention(self.db).cap_cut_ts, retention.cap_cut_ts)

    def test_clear_all_empties_history_totals_and_pending_approval(self):
        self.add(12, 40 * DAY)
        retention = hr.HistoryRetention(self.db)
        engine = self.telemetry()
        retention.telemetry_engine = engine
        self.assertFalse(retention.approved)
        retention.clear_all()
        self.assertEqual(self.count(), 0)
        self.assertEqual(engine.total_queries, 0)
        self.assertTrue(retention.approved)
        self.assertTrue(hr.HistoryRetention(self.db).approved)

    def test_a_run_ends_while_more_records_keep_expiring(self):
        retention = hr.HistoryRetention(self.db)
        self.add(10, 31 * DAY)
        real = retention._delete_batch

        def delete_then_age_more(now, over_cap):
            result = real(now, over_cap)
            if result[0]:
                # Written after the run started: it expires a moment after the run's cut-off.
                self.add(1, 30 * DAY - 0.5)
            return result

        retention._delete_batch = delete_then_age_more
        started = time.time()
        self.assertEqual(retention.run_once(now=started), 10)

    def interrupt_after_first_batch(self, retention, action):
        real, calls = retention._delete_batch, []

        def delete_then_act(now, over_cap):
            result = real(now, over_cap)
            calls.append(1)
            if len(calls) == 1:
                action()
            return result

        retention._delete_batch = delete_then_act

    def test_clearing_history_during_a_purge_keeps_newer_records(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        retention.apply(30, 20)
        self.add(200, 60)

        def clear_then_log_new_queries():
            retention.clear_all()
            self.add(15, 1, domain="after-clear.example")

        self.interrupt_after_first_batch(retention, clear_then_log_new_queries)
        retention.run_once()
        self.assertEqual(self.count("domain = 'after-clear.example'"), 15)

    def test_raising_the_limit_during_a_purge_stops_further_deletion(self):
        self.small_limits()
        retention = hr.HistoryRetention(self.db)
        retention.apply(30, 20)
        self.add(200, 60)
        self.interrupt_after_first_batch(retention, lambda: retention.apply(30, 1000))
        self.assertEqual(retention.run_once(), hr.BATCH_SIZE)
        self.assertEqual(self.count(), 200 - hr.BATCH_SIZE)

    def test_history_settings_are_not_open_to_regular_users(self):
        from web.app import BastionDashboardHandler
        self.assertFalse(BastionDashboardHandler._readonly_get_allowed("/api/history-settings"))

    def test_background_thread_applies_new_limits_and_stops(self):
        retention = hr.HistoryRetention(self.db)
        self.add(15, 10 * DAY)
        retention.start(first_delay=0, interval=3600)
        self.addCleanup(retention.stop)
        retention.apply(7, 1_000_000, confirm_delete=True)
        deadline = time.time() + 5
        while self.count() and time.time() < deadline:
            time.sleep(0.02)
        self.assertEqual(self.count(), 0)
        retention.stop()
        self.assertFalse(retention._thread.is_alive())


if __name__ == "__main__":
    unittest.main()
