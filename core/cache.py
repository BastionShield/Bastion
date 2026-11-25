import os
import sqlite3
import time
import logging
from contextlib import closing
from core.action_utils import (
    ensure_query_action_schema,
    ensure_query_history_indexes,
    query_action_detail,
    query_action_status,
)

logger = logging.getLogger("BastionCache")


class Cache:
    def __init__(self, db_path="data/cache.db"):
        self.db_path = db_path
        self._init_db()

    def _get_conn(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_db(self):
        with closing(self._get_conn()) as conn:
            with conn:
                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS verdicts (
                        domain TEXT PRIMARY KEY,
                        category TEXT,
                        confidence INTEGER,
                        reason TEXT,
                        updated_at REAL,
                        enabled INTEGER NOT NULL DEFAULT 1
                    );

                    CREATE TABLE IF NOT EXISTS query_history (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        timestamp REAL,
                        client_ip TEXT,
                        domain TEXT,
                        qtype TEXT,
                        action TEXT,
                        category TEXT,
                        blocklist TEXT DEFAULT '-',
                        action_detail TEXT
                    );
                    CREATE INDEX IF NOT EXISTS idx_qh_ts ON query_history(timestamp);
                    CREATE INDEX IF NOT EXISTS idx_qh_client ON query_history(client_ip);
                    CREATE INDEX IF NOT EXISTS idx_qh_domain ON query_history(domain);
                    CREATE INDEX IF NOT EXISTS idx_verdicts_updated_at ON verdicts(updated_at DESC);
                """)
                vcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(verdicts)").fetchall()}
                if "enabled" not in vcols:
                    conn.execute("ALTER TABLE verdicts ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")

                hcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(query_history)").fetchall()}
                if "blocklist" not in hcols:
                    conn.execute("ALTER TABLE query_history ADD COLUMN blocklist TEXT DEFAULT '-'")
                ensure_query_action_schema(conn)
                ensure_query_history_indexes(conn)

    def get_verdict(self, domain):
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            return None
        try:
            with closing(self._get_conn()) as conn:
                row = conn.execute("SELECT * FROM verdicts WHERE domain = ?", (clean,)).fetchone()
                if row:
                    return dict(row)
                parts = clean.split(".")
                for i in range(1, len(parts) - 1):
                    wc = "*." + ".".join(parts[i:])
                    row = conn.execute("SELECT * FROM verdicts WHERE domain = ?", (wc,)).fetchone()
                    if row:
                        return dict(row)
        except Exception as e:
            logger.error("Failed reading verdict for %s: %s", clean, e)
        return None

    def set_verdict(self, domain, category, confidence, reason, enabled=1):
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            return
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO verdicts (domain, category, confidence, reason, updated_at, enabled)
                        VALUES (?, ?, ?, ?, ?, ?)
                        """,
                        (clean, category, int(confidence or 0), reason or "", time.time(), int(bool(enabled)))
                    )
        except Exception as e:
            logger.error("Failed saving verdict for %s: %s", clean, e)

    def log_query(self, client_ip, domain, qtype, action, category, blocklist="-"):
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO query_history (timestamp, client_ip, domain, qtype, action, category, blocklist, action_detail)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        (time.time(), client_ip, domain, qtype, query_action_status(action), category,
                         (blocklist or "-"), query_action_detail(action))
                    )
        except Exception as e:
            logger.error("Failed logging query for %s: %s", domain, e)
