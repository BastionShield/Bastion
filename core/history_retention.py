"""Limits for saved query history.

Two limits are always on: a maximum age and a maximum number of records. Whichever
is reached first removes the oldest records. There is no "unlimited" setting.

Records are deleted in small batches on a background thread so DNS answers and new
history writes are not held up. The dashboard totals are rebuilt from saved
history at startup, so each batch also takes the deleted records out of the
in-memory totals; they then match what a restart would show.

An install whose existing history is already over the default limits deletes
nothing until an administrator approves it.
"""
import logging
import os
import sqlite3
import threading
import time
from contextlib import closing

logger = logging.getLogger("BastionHistory")

AGE_CHOICES_DAYS = (1, 7, 30, 90)
RECORD_CHOICES = (100_000, 250_000, 500_000, 1_000_000, 2_000_000, 5_000_000)
DEFAULT_MAX_AGE_DAYS = 30
DEFAULT_MAX_RECORDS = 1_000_000

CHECK_INTERVAL_SECONDS = 60.0
FIRST_CHECK_SECONDS = 20.0
BATCH_SIZE = 1000
BATCH_PAUSE_SECONDS = 0.05

_COLUMNS = "id, timestamp, client_ip, domain, action, action_detail"


class ConfirmationRequired(Exception):
    """Saving these limits would permanently delete records and was not confirmed."""

    def __init__(self, would_delete):
        super().__init__(f"{would_delete} records would be permanently deleted")
        self.would_delete = would_delete


class HistoryRetention:
    def __init__(self, db_path, telemetry_engine=None):
        self.db_path = os.path.abspath(db_path)
        self.telemetry_engine = telemetry_engine
        # Held while a batch is deleted and uncounted, so that clearing history or
        # changing the limits never happens in the middle of one.
        self.lock = threading.RLock()
        self.max_age_days = DEFAULT_MAX_AGE_DAYS
        self.max_records = DEFAULT_MAX_RECORDS
        self.approved = False        # nothing is deleted until the settings are known to be safe
        self.cap_cut_ts = 0.0        # newest record removed because of the record limit
        self.purging = False
        self._revision = 0           # bumped when limits change or history is cleared
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread = None
        try:
            self._load()
        except Exception:
            logger.exception("Could not read the query history limits; nothing will be deleted automatically.")

    # ---- storage ----
    def _connect(self):
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    @staticmethod
    def _save(conn, values):
        conn.executemany(
            "INSERT OR REPLACE INTO history_settings (key, value) VALUES (?, ?)",
            [(key, str(value)) for key, value in values.items()],
        )

    def _load(self):
        with self.lock, closing(self._connect()) as conn, conn:
            conn.execute("CREATE TABLE IF NOT EXISTS history_settings (key TEXT PRIMARY KEY, value TEXT)")
            stored = dict(conn.execute("SELECT key, value FROM history_settings").fetchall())
            if not stored:
                # First start with limits. Approve automatically only if the defaults delete nothing today.
                excess = self._count_excess(conn, DEFAULT_MAX_AGE_DAYS, DEFAULT_MAX_RECORDS)
                self.approved = excess == 0
                self._save(conn, {"max_age_days": self.max_age_days, "max_records": self.max_records,
                                  "approved": int(self.approved), "cap_cut_ts": 0})
                if not self.approved:
                    logger.warning(
                        "Saved query history is over the default limits (%s records). Nothing has been deleted; "
                        "an administrator must review History settings on the Dashboard.", f"{excess:,}")
                return
            age = int(stored.get("max_age_days", 0))
            records = int(stored.get("max_records", 0))
            if age not in AGE_CHOICES_DAYS or records not in RECORD_CHOICES:
                logger.warning("Saved query history limits are not valid; waiting for an administrator to set them.")
                return
            self.max_age_days, self.max_records = age, records
            self.approved = stored.get("approved") == "1"
            self.cap_cut_ts = float(stored.get("cap_cut_ts") or 0)

    # ---- counting ----
    @staticmethod
    def _count_excess(conn, max_age_days, max_records, now=None):
        """How many records the given limits would delete right now."""
        cutoff = (time.time() if now is None else now) - max_age_days * 86400
        total = conn.execute("SELECT COUNT(*) FROM query_history").fetchone()[0]
        expired = conn.execute("SELECT COUNT(*) FROM query_history WHERE timestamp < ?", (cutoff,)).fetchone()[0]
        return expired + max(0, total - expired - max_records)

    def _database_bytes(self):
        total = 0
        for path in (self.db_path, self.db_path + "-wal"):
            try:
                total += os.path.getsize(path)
            except OSError:
                pass
        return total

    @staticmethod
    def validate(max_age_days, max_records):
        # bool is a subclass of int and floats would be silently truncated; accept whole numbers only.
        if type(max_age_days) is not int or max_age_days not in AGE_CHOICES_DAYS:
            raise ValueError("Maximum age must be one of: " + ", ".join(str(v) for v in AGE_CHOICES_DAYS) + " days")
        if type(max_records) is not int or max_records not in RECORD_CHOICES:
            raise ValueError("Maximum records must be one of: " + ", ".join(f"{v:,}" for v in RECORD_CHOICES))

    def status(self):
        with closing(self._connect()) as conn:
            count = conn.execute("SELECT COUNT(*) FROM query_history").fetchone()[0]
            oldest = conn.execute("SELECT MIN(timestamp) FROM query_history").fetchone()[0]
            waiting = 0 if self.approved else self._count_excess(conn, self.max_age_days, self.max_records)
        return {
            "max_age_days": self.max_age_days,
            "max_records": self.max_records,
            "age_choices": list(AGE_CHOICES_DAYS),
            "record_choices": list(RECORD_CHOICES),
            "record_count": count,
            "oldest_timestamp": oldest,
            "database_bytes": self._database_bytes(),
            "pending_approval": not self.approved,
            "waiting_delete_count": waiting,
            "purging": self.purging,
        }

    def preview(self, max_age_days, max_records):
        self.validate(max_age_days, max_records)
        with closing(self._connect()) as conn:
            would_delete = self._count_excess(conn, max_age_days, max_records)
        lowered = max_age_days < self.max_age_days or max_records < self.max_records
        return {"would_delete": would_delete,
                "needs_confirmation": would_delete > 0 and (lowered or not self.approved)}

    # ---- changes made by an administrator ----
    def apply(self, max_age_days, max_records, confirm_delete=False):
        self.validate(max_age_days, max_records)
        with self.lock:
            check = self.preview(max_age_days, max_records)
            if check["needs_confirmation"] and confirm_delete is not True:
                raise ConfirmationRequired(check["would_delete"])
            with closing(self._connect()) as conn, conn:
                self._save(conn, {"max_age_days": max_age_days, "max_records": max_records, "approved": 1})
            self.max_age_days, self.max_records, self.approved = max_age_days, max_records, True
            self._revision += 1
        self._wake.set()
        return check

    def clear_all(self):
        """Clear Query History: delete everything and reset the dashboard totals."""
        with self.lock:
            with closing(self._connect()) as conn, conn:
                conn.execute("DELETE FROM query_history")
                # With no history left there is nothing waiting for approval.
                self._save(conn, {"max_age_days": self.max_age_days, "max_records": self.max_records,
                                  "approved": 1, "cap_cut_ts": 0})
            self.approved, self.cap_cut_ts = True, 0.0
            self._revision += 1
            if self.telemetry_engine is not None:
                self.telemetry_engine.clear_telemetry_history()

    # ---- purging ----
    def _delete_batch(self, now, over_cap):
        """Delete one batch. Returns (rows, records still over the record limit)."""
        with closing(self._connect()) as conn:
            with conn:
                cutoff = now - self.max_age_days * 86400
                rows = conn.execute(
                    f"SELECT {_COLUMNS} FROM query_history WHERE timestamp < ? ORDER BY timestamp, id LIMIT ?",
                    (cutoff, BATCH_SIZE)).fetchall()
                by_cap = not rows
                if by_cap:
                    if over_cap is None:
                        # Counted before the delete below takes the write lock, so writers are not held up.
                        over_cap = conn.execute("SELECT COUNT(*) FROM query_history").fetchone()[0] - self.max_records
                    if over_cap > 0:
                        rows = conn.execute(
                            f"SELECT {_COLUMNS} FROM query_history ORDER BY timestamp, id LIMIT ?",
                            (min(BATCH_SIZE, over_cap),)).fetchall()
                if not rows:
                    return [], 0
                conn.executemany("DELETE FROM query_history WHERE id = ?", [(row[0],) for row in rows])
                cut = self.cap_cut_ts
                if by_cap:
                    cut = max([cut] + [float(row[1] or 0) for row in rows])
                    self._save(conn, {"cap_cut_ts": cut})
            # Committed.
            self.cap_cut_ts = cut
        if by_cap:
            over_cap -= len(rows)
        return rows, over_cap

    def run_once(self, now=None):
        """Bring history within the limits. Returns the number of records deleted."""
        deleted, over_cap, counted_at = 0, None, None
        # One cut-off for the whole run. A moving one would keep finding newly expired
        # records on a busy network, and the run would never end.
        now = time.time() if now is None else now
        self.purging = True
        try:
            while not self._stop.is_set():
                with self.lock:
                    if not self.approved:
                        break
                    if counted_at != self._revision:
                        # New limits or cleared history: an earlier count of the excess is no longer true.
                        over_cap, counted_at = None, self._revision
                    rows, over_cap = self._delete_batch(now, over_cap)
                    if rows and self.telemetry_engine is not None:
                        self.telemetry_engine.forget_history_records(rows)
                if not rows:
                    break
                deleted += len(rows)
                self._stop.wait(BATCH_PAUSE_SECONDS)   # let DNS history writes through between batches
        finally:
            self.purging = False
            if deleted and self.telemetry_engine is not None:
                self.telemetry_engine.finish_history_purge()
        if deleted:
            logger.info("Query history limits removed %s old records.", f"{deleted:,}")
        return deleted

    # ---- background thread ----
    def start(self, first_delay=FIRST_CHECK_SECONDS, interval=CHECK_INTERVAL_SECONDS):
        if self._thread and self._thread.is_alive():
            return
        self._stop.clear()

        def loop():
            self._wake.wait(first_delay)
            while not self._stop.is_set():
                self._wake.clear()
                try:
                    self.run_once()
                except Exception:
                    logger.exception("Query history purge failed; it will be tried again.")
                self._wake.wait(interval)

        self._thread = threading.Thread(target=loop, name="history-retention", daemon=True)
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._wake.set()
        if self._thread:
            self._thread.join(timeout=5.0)
