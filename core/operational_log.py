"""Bounded, asynchronous operational event log for the dashboard."""
import json
import logging
import os
import queue
import re
import sqlite3
import threading
import time
import urllib.parse
from collections import deque
from contextlib import closing

logger = logging.getLogger("BastionOperationalLog")


class OperationalLogBridge(logging.Handler):
    """Copy Bastion INFO+ records into the bounded queue without doing disk I/O."""
    _SECRET_ASSIGNMENT_RE = re.compile(
        r"(?i)([\"']?(?:api[\s_-]?key|access[_-]?token|token|secret|password|authorization)[\"']?\s*[:=]\s*)(?:\"[^\"]*\"|'[^']*'|[^\s,;]+)"
    )
    _BEARER_RE = re.compile(r"(?i)(authorization\s*[:=]\s*)(?:bearer\s+)?[^\s,;]+(?:\s+[^\s,;]+)?")
    _URL_USERINFO_RE = re.compile(r"(?i)(https?://)[^/@\s]+@")
    _URL_QUERY_RE = re.compile(r"(?i)(https?://[^\s?#]+)\?[^\s#]+")

    def __init__(self, sink):
        super().__init__(level=logging.INFO)
        self.sink = sink

    @classmethod
    def _redact(cls, message):
        message = cls._BEARER_RE.sub(r"\1[redacted]", str(message or ""))
        message = cls._SECRET_ASSIGNMENT_RE.sub(r"\1[redacted]", message)
        message = cls._URL_USERINFO_RE.sub(r"\1[redacted]@", message)
        return cls._URL_QUERY_RE.sub(r"\1?[redacted]", message)

    def emit(self, record):
        try:
            name = str(record.name or "")
            if not name.startswith("Bastion") or name == "BastionOperationalLog":
                return
            level = record.levelname.upper()
            summary = self._redact(record.getMessage())
            module = name.removeprefix("Bastion") or "System"
            event_type = {
                "Shield": "shield_sync",
                "Guards": "policy_rule",
                "Engine": "ai_activity",
                "DomainInsights": "domain_review",
                "Tunneling": "threat_detection",
                "Upstream": "upstream",
                "Policy": "policy",
            }.get(module, "system")
            label = {
                "Shield": "Shield",
                "Guards": "Policy Rule",
                "Engine": "Experimental AI",
                "DomainInsights": "Domain Review",
                "Tunneling": "Threat Detection",
                "Upstream": "Upstream DNS",
                "Policy": "Policy",
            }.get(module, module)
            self.sink.record_event(
                event_type,
                f"[{label}] {summary}",
                severity=level,
                details={"source": name},
            )
        except Exception:
            # Logging must never disrupt the operation that emitted the record.
            self.handleError(record)


class OperationalLog:
    """Non-blocking event ingress with a bounded queue and background SQLite writer."""
    def __init__(self, db_path, max_rows=5000, queue_size=4096, ring_size=1000):
        self.db_path = os.path.abspath(db_path)
        self.max_rows = max(500, int(max_rows))
        self._queue = queue.Queue(maxsize=max(128, int(queue_size)))
        self._ring = deque(maxlen=max(100, int(ring_size)))
        self._ring_lock = threading.Lock()
        self._started = False
        self._start_lock = threading.Lock()
        self._dropped = 0
        self._drop_lock = threading.Lock()
        self._last_trim_at = 0.0
        self._next_id = 1
        self._id_lock = threading.Lock()
        self._init_db()

    def _connect(self):
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=5.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA synchronous=NORMAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    def _connect_readonly(self):
        uri = "file:" + urllib.parse.quote(self.db_path, safe="/") + "?mode=ro"
        conn = sqlite3.connect(uri, uri=True, timeout=0.2)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_db(self):
        try:
            with closing(self._connect()) as conn:
                with conn:
                    conn.execute("PRAGMA journal_mode=WAL")
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS operational_events (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            timestamp REAL NOT NULL,
                            severity TEXT NOT NULL,
                            event_type TEXT NOT NULL,
                            summary TEXT NOT NULL,
                            client_ip TEXT NOT NULL DEFAULT '',
                            domain TEXT NOT NULL DEFAULT '',
                            details TEXT NOT NULL DEFAULT ''
                        )
                    """)
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_operational_events_ts ON operational_events(timestamp DESC, id DESC)")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_operational_events_type ON operational_events(event_type, id DESC)")
                    self._next_id = int(conn.execute("SELECT COALESCE(MAX(id),0)+1 FROM operational_events").fetchone()[0] or 1)
        except Exception:
            logger.exception("Could not initialize operational event log")

    def start(self):
        with self._start_lock:
            if self._started:
                return
            self._started = True
            threading.Thread(target=self._writer_loop, name="BastionOperationalLog", daemon=True).start()

    def record_event(self, event_type, summary, severity="INFO", client_ip="", domain="", details=None, timestamp=None):
        """Queue one compact event; callers never wait for SQLite or the dashboard."""
        details_json = json.dumps(details or {}, ensure_ascii=False, separators=(",", ":"), default=str)
        if len(details_json) > 2000:
            details_json = json.dumps({"note": "details truncated"}, separators=(",", ":"))
        with self._id_lock:
            event_id = self._next_id
            self._next_id += 1
        values = (
            float(timestamp or time.time()),
            str(severity or "INFO")[:16].upper(),
            str(event_type or "system")[:48],
            str(summary or event_type or "Event")[:240],
            str(client_ip or "")[:64],
            str(domain or "")[:253].lower().rstrip("."),
            details_json,
        )
        item = (event_id, *values)
        try:
            self._queue.put_nowait(item)
            with self._ring_lock:
                self._ring.append(self._format_row(event_id, values))
            return True
        except queue.Full:
            with self._drop_lock:
                self._dropped += 1
            return False

    def _writer_loop(self):
        while True:
            first = self._queue.get()
            batch = [first]
            deadline = time.monotonic() + 0.25
            while len(batch) < 100:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    batch.append(self._queue.get(timeout=remaining))
                except queue.Empty:
                    break
            try:
                with closing(self._connect()) as conn:
                    with conn:
                        conn.executemany(
                            "INSERT INTO operational_events(id,timestamp,severity,event_type,summary,client_ip,domain,details) VALUES(?,?,?,?,?,?,?,?)",
                            batch,
                        )
                        now_mono = time.monotonic()
                        if now_mono - self._last_trim_at >= 60.0:
                            conn.execute(
                                "DELETE FROM operational_events WHERE id NOT IN "
                                "(SELECT id FROM operational_events ORDER BY id DESC LIMIT ?)",
                                (self.max_rows,),
                            )
                            self._last_trim_at = now_mono
            except Exception:
                logger.debug("Operational event batch write failed", exc_info=True)
            finally:
                for _ in batch:
                    self._queue.task_done()

    @staticmethod
    def _format_row(event_id, row):
        return {
            "id": int(event_id), "timestamp": float(row[0]), "severity": row[1],
            "event_type": row[2], "summary": row[3], "client_ip": row[4],
            "domain": row[5], "details": row[6],
        }

    @staticmethod
    def _format_db_row(row):
        item = dict(row)
        try:
            item["details"] = json.loads(item.get("details") or "{}")
        except (TypeError, ValueError):
            item["details"] = {}
        return item

    def get_events(self, mode="static", after_id=0, limit=300):
        limit = max(1, min(500, int(limit or 300)))
        after_id = max(0, int(after_id or 0))
        live_incremental = str(mode).lower() == "live" and after_id > 0
        db_rows = []
        try:
            with closing(self._connect_readonly()) as conn:
                if live_incremental:
                    rows = conn.execute(
                        "SELECT id,timestamp,severity,event_type,summary,client_ip,domain,details "
                        "FROM operational_events WHERE id > ? AND event_type NOT IN ('block_decision','dns_query') ORDER BY id ASC LIMIT ?", (after_id, limit)
                    ).fetchall()
                else:
                    rows = conn.execute(
                        "SELECT id,timestamp,severity,event_type,summary,client_ip,domain,details "
                        "FROM operational_events WHERE event_type NOT IN ('block_decision','dns_query') ORDER BY id DESC LIMIT ?", (limit,)
                    ).fetchall()
                    rows.reverse()
                db_rows = [self._format_db_row(row) for row in rows]
        except Exception:
            logger.debug("Operational event read failed", exc_info=True)
        with self._ring_lock:
            ring_rows = [dict(row) for row in self._ring if row.get("event_type") not in ("block_decision", "dns_query")]
        if live_incremental:
            ring_rows = [row for row in ring_rows if int(row.get("id") or 0) > after_id]
        merged = {int(row["id"]): row for row in db_rows if row.get("id") is not None}
        for row in ring_rows:
            merged.setdefault(int(row["id"]), row)
        ordered = [merged[event_id] for event_id in sorted(merged)]
        return ordered[-limit:] if not live_incremental else ordered[:limit]

    def latest_id(self):
        with self._ring_lock:
            if self._ring:
                return int(self._ring[-1]["id"])
        try:
            with closing(self._connect()) as conn:
                row = conn.execute("SELECT COALESCE(MAX(id),0) FROM operational_events").fetchone()
                return int(row[0] or 0)
        except Exception:
            return 0

    @property
    def dropped_count(self):
        with self._drop_lock:
            return self._dropped
