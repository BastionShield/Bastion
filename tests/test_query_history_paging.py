"""Query history is returned in bounded pages, even for limit=all."""
import os
import sqlite3
import tempfile
import time
import unittest
from contextlib import closing
from unittest.mock import patch

import bastion
from web.app import BastionDashboardHandler

TOTAL = 4500


class QueryHistoryPagingTests(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self._tmp.cleanup)
        for name in ("bastion_app", "warden_app"):
            patcher = patch.object(BastionDashboardHandler, name, None, create=True)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.app = bastion.Bastion(data_dir=self._tmp.name, port=15353)
        now = time.time()
        with closing(sqlite3.connect(self.app.cache.db_path)) as conn, conn:
            conn.executemany(
                "INSERT INTO query_history (timestamp, client_ip, domain, qtype, action, category) "
                "VALUES (?, '192.168.1.20', ?, 'A', 'allowed', 'legitimate')",
                [(now, f"host{i}.example") for i in range(TOTAL)],
            )

    def fetch(self, **params):
        handler = BastionDashboardHandler.__new__(BastionDashboardHandler)
        handler._app = lambda: self.app
        handler._current_user = lambda: {"id": 1, "role": "admin"}
        responses = []
        handler._send_json = lambda body, st=200, headers=None: responses.append((body, st))
        handler.serve_query_history_api({key: [str(value)] for key, value in params.items()})
        return responses[-1]

    def test_unbounded_requests_return_one_page(self):
        for requested in ("all", "ALL", "0", "999999"):
            body, status = self.fetch(limit=requested)
            self.assertEqual(status, 200, body)
            self.assertEqual((len(body["rows"]), body["limit"], body["total"]), (2000, 2000, TOTAL), requested)
            self.assertTrue(body["has_more"])
            self.assertTrue(body["next_cursor"])

    def test_cursor_reaches_every_row_once(self):
        seen, cursor, sizes = [], 0, []
        for _ in range(10):
            body, _status = self.fetch(limit="all", cursor=cursor)
            sizes.append(len(body["rows"]))
            seen.extend(row["id"] for row in body["rows"])
            if not body["has_more"]:
                break
            cursor = body["next_cursor"]
        self.assertEqual(sizes, [2000, 2000, 500])
        self.assertEqual((len(seen), len(set(seen))), (TOTAL, TOTAL))
        self.assertEqual(seen, sorted(seen, reverse=True))

    def test_small_results_and_numbered_limits_are_unchanged(self):
        body, _status = self.fetch(limit="all", domain="host7.example")
        self.assertEqual((len(body["rows"]), body["has_more"], body["next_cursor"]), (1, False, 0))
        body, _status = self.fetch(limit=500)
        self.assertEqual((len(body["rows"]), body["limit"]), (500, 500))
        body, _status = self.fetch()
        self.assertEqual(len(body["rows"]), 500)

    def test_invalid_limit_is_still_rejected(self):
        _body, status = self.fetch(limit="everything")
        self.assertEqual(status, 400)


if __name__ == "__main__":
    unittest.main()
