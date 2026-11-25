"""Unit tests for query-history action normalization and migration."""
import sqlite3
import unittest

from core.action_utils import (
    ensure_query_action_schema,
    ensure_query_history_indexes,
    query_action_detail,
    query_action_status,
)


class QueryActionNormalizationTests(unittest.TestCase):
    def test_action_detail_preserves_specific_action(self):
        self.assertEqual(query_action_detail("Block Static"), "block_static")
        self.assertEqual(query_action_detail("block_ai"), "block_ai")
        self.assertEqual(query_action_detail(None), "allow")

    def test_action_status_maps_legacy_and_current_values(self):
        for action in ("allow", "Allowed", "guard"):
            with self.subTest(action=action):
                self.assertEqual(query_action_status(action), "allowed")
        for action in ("block_static", "block_ai", "deny", "denied"):
            with self.subTest(action=action):
                self.assertEqual(query_action_status(action), "blocked")
        self.assertEqual(query_action_status("unknown-legacy-value"), "allowed")


class QueryActionMigrationTests(unittest.TestCase):
    def setUp(self):
        self.conn = sqlite3.connect(":memory:")
        self.conn.execute("""
            CREATE TABLE query_history (
                id INTEGER PRIMARY KEY,
                timestamp REAL,
                client_ip TEXT,
                domain TEXT,
                action TEXT
            )
        """)
        self.conn.executemany(
            "INSERT INTO query_history(id, action) VALUES(?, ?)",
            [(1, "allow"), (2, "block_static"), (3, "block_ai"), (4, "guard"), (5, "deny")],
        )

    def tearDown(self):
        self.conn.close()

    def test_migration_preserves_detail_and_normalizes_status(self):
        ensure_query_action_schema(self.conn)
        rows = self.conn.execute(
            "SELECT id, action, action_detail FROM query_history ORDER BY id"
        ).fetchall()
        self.assertEqual(rows, [
            (1, "allowed", "allow"),
            (2, "blocked", "block_static"),
            (3, "blocked", "block_ai"),
            (4, "allowed", "guard"),
            (5, "blocked", "deny"),
        ])

    def test_migration_is_safe_to_run_again(self):
        ensure_query_action_schema(self.conn)
        before = self.conn.execute(
            "SELECT id, action, action_detail FROM query_history ORDER BY id"
        ).fetchall()
        ensure_query_action_schema(self.conn)
        after = self.conn.execute(
            "SELECT id, action, action_detail FROM query_history ORDER BY id"
        ).fetchall()
        self.assertEqual(after, before)

    def test_history_indexes_are_idempotent(self):
        ensure_query_history_indexes(self.conn)
        ensure_query_history_indexes(self.conn)
        indexes = {
            row[0] for row in self.conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index'"
            )
        }
        self.assertIn("idx_qh_lower_client_id", indexes)
        self.assertIn("idx_qh_lower_domain_id", indexes)


if __name__ == "__main__":
    unittest.main()
