import asyncio
import json
import logging
import os
import sqlite3
import threading
import time
from collections import OrderedDict, deque
from contextlib import closing

try:
    import psutil
except ImportError:
    psutil = None

from core.clients import normalize_ip, canonical_client_key
from core.device_fingerprint import DEVICE_TYPE_BY_ID
from core.action_utils import (
    ensure_query_action_schema,
    ensure_query_history_indexes,
    query_action_detail,
    query_action_status,
)

logger = logging.getLogger("BastionTelemetry")


class TelemetryEngine:
    """
    Non-blocking query-history writer, lightweight resolver metrics sampler,
    and in-memory traffic anomaly and beaconing detector.
    """
    def __init__(
        self,
        cache_db_path,
        shield_db_path,
        client_manager=None,
        subnet_policy_engine=None,
        device_fingerprint=None,
        tunneling_detector=None,
        policy_engine=None,
        siem_exporter=None,
        get_cache_stats_fn=None,
        get_verdict_fn=None,
        get_blocking_verdict_count_fn=None,
        get_dns_settings_fn=None,
    ):
        self.cache_db_path = os.path.abspath(cache_db_path)
        self.shield_db_path = os.path.abspath(shield_db_path)
        self.client_manager = client_manager
        self.subnet_policy_engine = subnet_policy_engine
        self.device_fingerprint = device_fingerprint
        self.tunneling_detector = tunneling_detector
        self.policy_engine = policy_engine
        self.siem_exporter = siem_exporter
        self._get_cache_stats_fn = get_cache_stats_fn
        self.operational_log = None
        self._last_cache_event_at = 0.0
        self._last_cache_event_values = None
        self._last_upstream_alert_at = 0.0

        self._get_verdict_fn = get_verdict_fn
        self._get_blocking_verdict_count_fn = get_blocking_verdict_count_fn
        self._get_dns_settings_fn = get_dns_settings_fn

        # In-Memory Telemetry Counters & Ring Buffer
        self.telemetry_lock = threading.RLock()
        self.total_queries = 0
        self.total_blocked = 0
        self.ai_blocked = 0
        self.action_counts = {"allow": 0, "guard": 0, "block_ai": 0, "block_static": 0}
        self.client_counts = {}
        self.client_action_counts = {}
        self.domain_action_counts = {}
        self.top_blocked_domain = {"domain": "", "count": 0}
        self.top_allowed_domain = {"domain": "", "count": 0}
        self.client_last_seen = {}
        self.all_clients = set()
        self.recent_queries = deque(maxlen=200)

        # Background thread queue for SQLite query_history persistence
        self.history_queue = deque(maxlen=25000)
        self.history_event = threading.Event()
        self.history_worker_started = False
        self._worker_start_lock = threading.Lock()

        # Passive device fingerprinting is intentionally decoupled from DNS
        # request handling. Deduplication bounds repeated (client, domain) work.
        self.fingerprint_queue = deque()
        self.fingerprint_queue_limit = 4096
        self.fingerprint_queue_drops = 0
        self.fingerprint_pending = set()
        self.fingerprint_observed = OrderedDict()
        self.fingerprint_observed_limit = 16384
        self.fingerprint_lock = threading.Lock()
        self.fingerprint_event = threading.Event()
        self.fingerprint_worker_started = False

        # Current DNS dashboard metrics and in-memory anomaly detection.
        self.vitals_lock = threading.RLock()
        self.vitals_history = deque(maxlen=1)
        self.query_actions_history = deque(maxlen=60)
        self.client_activity_history = deque(maxlen=60)
        self.rolling_60s_events = deque(maxlen=15000)
        self.upstream_latencies_ms = deque(maxlen=240)
        self.upstream_servfails = deque(maxlen=240)
        self.last_upstream_latency_ms = 0.0
        self.client_baseline_qpm = {}
        self.active_anomalies = []
        self.dismissed_anomalies = {}
        self.vitals_sampling_in_progress = False

        # Dashboard readers share short-lived snapshots so concurrent visitors
        # do not repeatedly copy large counters or rescan the rolling event ring.
        self._live_snapshot_cache_lock = threading.Lock()
        self._live_snapshot_cache = None
        self._live_snapshot_cache_ts = 0.0
        self._vitals_snapshot_cache_lock = threading.Lock()
        self._vitals_snapshot_cache = None
        self._vitals_snapshot_cache_ts = 0.0

    def _get_conn(self):
        os.makedirs(os.path.dirname(self.cache_db_path), exist_ok=True)
        conn = sqlite3.connect(self.cache_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _emit_siem_event(self, event_type, severity="MEDIUM", client_ip="", domain="", details=None, cooldown_sec=15.0):
        if self.siem_exporter is not None:
            try:
                self.siem_exporter.emit(
                    event_type=event_type,
                    severity=severity,
                    client_ip=client_ip,
                    domain=domain,
                    details=details,
                    cooldown_sec=cooldown_sec,
                )
            except Exception:
                pass

    def lookup_client_device_meta_fast(self, nip):
        if not nip or self.device_fingerprint is None:
            return None, ""
        try:
            prof = self.device_fingerprint.get_Saved_profile_fast(nip)
            if not prof:
                return None, ""
            dtype = prof.get("selected_device_type") or None
            if not dtype:
                return None, ""
            cust = prof.get("custom_device_label") or ""
            t_meta = DEVICE_TYPE_BY_ID.get(dtype)
            dlabel = cust or (t_meta["label"] if t_meta else dtype)
            return dtype, dlabel
        except Exception:
            return None, ""

    # ---- 1. Seeding, Recording & Batch SQLite Flushing ----
    def seed_telemetry_from_db(self, initial_verdict_domains=None):
        try:
            seed_domains = set(initial_verdict_domains or ())
            with closing(self._get_conn()) as conn:
                conn.execute("""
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
                    )
                """)
                ensure_query_action_schema(conn)
                ensure_query_history_indexes(conn)
                tq = conn.execute("SELECT COUNT(*) FROM query_history").fetchone()[0]
                tb = conn.execute("SELECT COUNT(*) FROM query_history WHERE action = 'blocked'").fetchone()[0]
                ab = conn.execute("SELECT COUNT(*) FROM query_history WHERE action_detail = 'block_ai'").fetchone()[0]
                ac = {r[0]: int(r[1]) for r in conn.execute("SELECT action_detail, COUNT(*) FROM query_history GROUP BY action_detail") if r[0]}

                client_action_counts = {}
                for r in conn.execute(
                    "SELECT client_ip, action, action_detail, COUNT(*) FROM query_history "
                    "WHERE client_ip IS NOT NULL AND client_ip != '' GROUP BY client_ip, action, action_detail"
                ).fetchall():
                    nip = normalize_ip(r[0])
                    if not nip:
                        continue
                    action = str(r[1] or "allowed").lower()
                    detail = str(r[2] or action).lower()
                    amount = int(r[3] or 0)
                    counts = client_action_counts.setdefault(nip, {"total": 0, "blocked": 0, "allowed": 0, "actions": {}})
                    counts["total"] += amount
                    counts["actions"][detail] = counts["actions"].get(detail, 0) + amount
                    if action == "blocked":
                        counts["blocked"] += amount
                    elif action == "allowed":
                        counts["allowed"] += amount

                domain_action_counts = {}
                for r in conn.execute(
                    "SELECT domain, action, COUNT(*) FROM query_history "
                    "WHERE domain IS NOT NULL AND domain != '' GROUP BY LOWER(domain), action"
                ).fetchall():
                    domain = str(r[0] or "").lower().strip().rstrip(".")
                    if not domain:
                        continue
                    counts = domain_action_counts.setdefault(domain, {"total": 0, "blocked": 0, "allowed": 0})
                    action = str(r[1] or "allow").lower()
                    amount = int(r[2] or 0)
                    counts["total"] += amount
                    if action == "blocked":
                        counts["blocked"] += amount
                    elif action == "allowed":
                        counts["allowed"] += amount

                top_blocked_domain = min(
                    ((domain, counts["blocked"]) for domain, counts in domain_action_counts.items() if counts["blocked"] > 0),
                    key=lambda item: (-item[1], item[0]),
                    default=("", 0),
                )
                top_allowed_domain = min(
                    ((domain, counts["allowed"]) for domain, counts in domain_action_counts.items() if counts["allowed"] > 0),
                    key=lambda item: (-item[1], item[0]),
                    default=("", 0),
                )

                cc = {}
                last_seen = {}
                all_c = set()
                for r in conn.execute(
                    "SELECT client_ip, COUNT(*), MAX(timestamp) FROM query_history "
                    "WHERE client_ip IS NOT NULL AND client_ip != '' GROUP BY client_ip"
                ).fetchall():
                    nip = normalize_ip(r[0])
                    if nip:
                        all_c.add(nip)
                        cc[nip] = cc.get(nip, 0) + int(r[1] or 0)
                        if r[2] is not None:
                            last_seen[nip] = max(last_seen.get(nip, 0.0), float(r[2]))

                rows = conn.execute(
                    "SELECT timestamp, client_ip, domain, qtype, action, action_detail, category, "
                    "COALESCE(NULLIF(blocklist, ''), '-') AS blocklist "
                    "FROM query_history WHERE timestamp <= ? ORDER BY timestamp DESC, id DESC LIMIT 200",
                    (time.time(),),
                ).fetchall()

                for d_row in conn.execute(
                    "SELECT DISTINCT domain FROM query_history WHERE domain IS NOT NULL ORDER BY id DESC LIMIT 5000"
                ).fetchall():
                    if d_row[0]:
                        seed_domains.add(str(d_row[0]).lower().strip())

                recent_list = []
                for r in rows:
                    d = dict(r)
                    cip = normalize_ip(d.get("client_ip") or "")
                    d["client_ip"] = cip
                    sub_pol = self.subnet_policy_engine.match_ip(cip) if self.subnet_policy_engine else None
                    d["subnet_label"] = sub_pol.get("label") if sub_pol else ""
                    d["subnet_cidr"] = sub_pol.get("cidr") if sub_pol else ""
                    d["subnet_mode"] = sub_pol.get("policy_mode") if sub_pol else ""
                    dtype, dlabel = self.lookup_client_device_meta_fast(cip)
                    d["device_type"] = dtype
                    d["device_label"] = dlabel
                    v = self._get_verdict_fn((d.get("domain") or "").lower()) if callable(self._get_verdict_fn) else None
                    d["confidence"] = v.get("confidence") if v else None
                    d["reason"] = v.get("reason") if v else None
                    recent_list.append(d)

            if self.subnet_policy_engine is not None and seed_domains:
                self.subnet_policy_engine.seed_known_domains(seed_domains)

            with self.telemetry_lock:
                self.total_queries = int(tq or 0)
                self.total_blocked = int(tb or 0)
                self.ai_blocked = int(ab or 0)
                for k, v in ac.items():
                    self.action_counts[k] = self.action_counts.get(k, 0) + v
                self.client_counts = cc
                self.client_action_counts = client_action_counts
                self.domain_action_counts = domain_action_counts
                self.top_blocked_domain = {"domain": top_blocked_domain[0], "count": top_blocked_domain[1]}
                self.top_allowed_domain = {"domain": top_allowed_domain[0], "count": top_allowed_domain[1]}
                self.client_last_seen = last_seen
                self.all_clients = all_c
                self.recent_queries.clear()
                for item in reversed(recent_list):
                    self.recent_queries.appendleft(item)

            now_seed = time.time()
            cutoff_seed = now_seed - 65.0
            with self.vitals_lock:
                self.rolling_60s_events.clear()
                for item in reversed(recent_list):
                    ts_val = float(item.get("timestamp") or 0.0)
                    if ts_val >= cutoff_seed:
                        act_s = (item.get("action_detail") or item.get("action") or "allowed").strip()
                        self.rolling_60s_events.append((
                            ts_val,
                            item.get("client_ip") or "",
                            (item.get("domain") or "").lower(),
                            "block" in act_s,
                            act_s,
                        ))
        except Exception as e:
            logger.error("Failed seeding telemetry counters from SQLite: %s", e)

    def start_history_worker(self):
        if (self.history_worker_started and
                (self.device_fingerprint is None or self.fingerprint_worker_started)):
            return
        with self._worker_start_lock:
            if not self.history_worker_started:
                self.history_worker_started = True
                threading.Thread(target=self._history_writer_thread_loop, daemon=True).start()
            if self.device_fingerprint is not None and not self.fingerprint_worker_started:
                self.fingerprint_worker_started = True
                threading.Thread(target=self._fingerprint_observer_thread_loop, daemon=True).start()

    def _queue_fingerprint_observation(self, client_ip, domain):
        if not self.device_fingerprint or not client_ip or not domain:
            return
        key = (client_ip, domain)
        with self.fingerprint_lock:
            if key in self.fingerprint_pending or key in self.fingerprint_observed:
                return
            if len(self.fingerprint_queue) >= self.fingerprint_queue_limit:
                dropped = self.fingerprint_queue.popleft()
                self.fingerprint_pending.discard(dropped)
                self.fingerprint_queue_drops += 1
            self.fingerprint_pending.add(key)
            self.fingerprint_queue.append(key)
            self.fingerprint_event.set()

    def _fingerprint_observer_thread_loop(self):
        while True:
            self.fingerprint_event.wait()
            self.fingerprint_event.clear()
            while True:
                with self.fingerprint_lock:
                    if not self.fingerprint_queue:
                        break
                    client_ip, domain = self.fingerprint_queue.popleft()
                    key = (client_ip, domain)
                    self.fingerprint_pending.discard(key)
                    self.fingerprint_observed[key] = None
                    self.fingerprint_observed.move_to_end(key)
                    while len(self.fingerprint_observed) > self.fingerprint_observed_limit:
                        self.fingerprint_observed.popitem(last=False)
                try:
                    self.device_fingerprint.observe_query(client_ip, domain)
                except Exception:
                    logger.debug("Passive DNS fingerprint observation skipped", exc_info=True)

    def _history_writer_thread_loop(self):
        while True:
            self.history_event.wait(timeout=1.2)
            self.history_event.clear()
            while self.history_queue:
                batch = []
                while self.history_queue and len(batch) < 2000:
                    batch.append(self.history_queue.popleft())
                if batch:
                    self._write_history_batch(batch)

    def _write_history_batch(self, batch):
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.executemany(
                        """
                        INSERT INTO query_history (timestamp, client_ip, domain, qtype, action, category, blocklist, action_detail)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        """,
                        batch,
                    )
                    # Reuse the existing asynchronous query-history batch to
                    # record block decisions; no second per-query hot-path work.
        except Exception as e:
            logger.error("Failed batch-flushing %d query logs to SQLite: %s", len(batch), e)

    def record_query(self, client_ip, domain, qtype, action, category, blocklist="-",
                     normalized_client_ip=False):
        """
        O(1) non-blocking query logger invoked from the DNS resolution path.
        Updates in-memory counters, passive device fingerprinting, and rolling 60s
        telemetry, then enqueues the row for background SQLite WAL persistence.
        """
        now = time.time()
        nip = str(client_ip or "").strip() if normalized_client_ip else normalize_ip(client_ip)
        clean_domain = (domain or "").lower().strip().rstrip(".")
        bl_val = (blocklist or "").strip() or "-"
        act_str = query_action_detail(action)
        action_status = query_action_status(act_str)


        dtype, dlabel = self.lookup_client_device_meta_fast(nip)
        if not dtype and clean_domain:
            self._queue_fingerprint_observation(nip, clean_domain)

        sub_pol = self.subnet_policy_engine.match_ip(nip) if self.subnet_policy_engine is not None else None
        sub_label = sub_pol.get("label") if sub_pol else ""
        sub_cidr = sub_pol.get("cidr") if sub_pol else ""
        sub_mode = sub_pol.get("policy_mode") if sub_pol else ""

        v_info = self._get_verdict_fn(clean_domain) if callable(self._get_verdict_fn) else None
        row_dict = {
            "timestamp": now,
            "client_ip": nip,
            "domain": domain,
            "qtype": qtype,
            "action": action_status,
            "action_detail": act_str,
            "category": category,
            "blocklist": bl_val,
            "subnet_label": sub_label,
            "subnet_cidr": sub_cidr,
            "subnet_mode": sub_mode,
            "device_type": dtype,
            "device_label": dlabel,
            "confidence": v_info.get("confidence") if v_info else None,
            "reason": v_info.get("reason") if v_info else None,
        }

        with self.telemetry_lock:
            self.total_queries += 1
            is_blk = action_status == "blocked"
            if is_blk:
                self.total_blocked += 1
            if act_str == "block_ai":
                self.ai_blocked += 1
            self.action_counts[act_str] = self.action_counts.get(act_str, 0) + 1
            if nip:
                self.client_counts[nip] = self.client_counts.get(nip, 0) + 1
                action_counts = self.client_action_counts.setdefault(
                    nip, {"total": 0, "blocked": 0, "allowed": 0, "actions": {}}
                )
                action_counts["total"] += 1
                action_map = action_counts.setdefault("actions", {})
                action_map[act_str.lower()] = action_map.get(act_str.lower(), 0) + 1
                if "block" in act_str.lower():
                    action_counts["blocked"] += 1
                elif act_str.lower() in ("allow", "allowed", "guard"):
                    action_counts["allowed"] += 1
                self.client_last_seen[nip] = now
                self.all_clients.add(nip)
            if clean_domain:
                domain_counts = self.domain_action_counts.setdefault(
                    clean_domain, {"total": 0, "blocked": 0, "allowed": 0}
                )
                domain_counts["total"] += 1
                if "block" in act_str.lower():
                    domain_counts["blocked"] += 1
                    current = self.top_blocked_domain
                    if (domain_counts["blocked"] > current["count"]
                            or (domain_counts["blocked"] == current["count"] and clean_domain < current["domain"])):
                        self.top_blocked_domain = {"domain": clean_domain, "count": domain_counts["blocked"]}
                elif act_str.lower() in ("allow", "allowed", "guard"):
                    domain_counts["allowed"] += 1
                    current = self.top_allowed_domain
                    if (domain_counts["allowed"] > current["count"]
                            or (domain_counts["allowed"] == current["count"] and clean_domain < current["domain"])):
                        self.top_allowed_domain = {"domain": clean_domain, "count": domain_counts["allowed"]}
            self.recent_queries.appendleft(row_dict)

        with self.vitals_lock:
            self.rolling_60s_events.append((now, nip, clean_domain, is_blk, act_str))

        self.start_history_worker()
        self.history_queue.append((now, nip, domain, qtype, action_status, category, bl_val, act_str))
        if len(self.history_queue) >= 250:
            self.history_event.set()

    def clear_telemetry_history(self):
        with self.telemetry_lock:
            self.total_queries = 0
            self.total_blocked = 0
            self.ai_blocked = 0
            self.action_counts = {"allow": 0, "guard": 0, "block_ai": 0, "block_static": 0}
            self.client_counts.clear()
            self.client_action_counts.clear()
            self.domain_action_counts.clear()
            self.top_blocked_domain = {"domain": "", "count": 0}
            self.top_allowed_domain = {"domain": "", "count": 0}
            self.client_last_seen.clear()
            self.recent_queries.clear()
        with self.vitals_lock:
            self.rolling_60s_events.clear()
            self.vitals_history.clear()
            self.query_actions_history.clear()
            self.client_activity_history.clear()
            self.active_anomalies = []
        self.history_queue.clear()
        with self._live_snapshot_cache_lock:
            self._live_snapshot_cache = None
            self._live_snapshot_cache_ts = 0.0
        with self._vitals_snapshot_cache_lock:
            self._vitals_snapshot_cache = None
            self._vitals_snapshot_cache_ts = 0.0

    def forget_history_records(self, rows):
        """
        Take deleted history rows out of the in-memory totals.

        rows are (id, timestamp, client_ip, domain, action, action_detail), the oldest
        records first. The counting mirrors seed_telemetry_from_db so that the totals
        match what a restart would show.
        """
        newest_deleted = 0.0
        with self.telemetry_lock:
            for _row_id, ts, client_ip, domain, action, detail in rows:
                newest_deleted = max(newest_deleted, float(ts or 0.0))
                status = str(action or "").lower()
                self.total_queries = max(0, self.total_queries - 1)
                if action == "blocked":
                    self.total_blocked = max(0, self.total_blocked - 1)
                if detail == "block_ai":
                    self.ai_blocked = max(0, self.ai_blocked - 1)
                if detail and detail in self.action_counts:
                    self.action_counts[detail] = max(0, self.action_counts[detail] - 1)

                nip = normalize_ip(client_ip) if client_ip else ""
                if nip:
                    remaining = self.client_counts.get(nip, 0) - 1
                    if remaining > 0:
                        self.client_counts[nip] = remaining
                        counts = self.client_action_counts.get(nip)
                        if counts:
                            counts["total"] = max(0, counts["total"] - 1)
                            if status in ("blocked", "allowed"):
                                counts[status] = max(0, counts[status] - 1)
                            key = str(detail or status or "allowed").lower()
                            actions = counts.get("actions") or {}
                            if actions.get(key, 0) > 1:
                                actions[key] -= 1
                            else:
                                actions.pop(key, None)
                    else:
                        self.client_counts.pop(nip, None)
                        self.client_action_counts.pop(nip, None)
                        self.client_last_seen.pop(nip, None)
                        self.all_clients.discard(nip)

                name = str(domain or "").lower().strip().rstrip(".")
                counts = self.domain_action_counts.get(name)
                if counts:
                    counts["total"] -= 1
                    if status in ("blocked", "allowed"):
                        counts[status] = max(0, counts[status] - 1)
                    if counts["total"] <= 0:
                        del self.domain_action_counts[name]

            # Records are deleted oldest first, so anything this old in the live list is gone too.
            kept = [r for r in self.recent_queries if float(r.get("timestamp") or 0.0) > newest_deleted]
            if len(kept) != len(self.recent_queries):
                self.recent_queries.clear()
                self.recent_queries.extend(kept)

    def finish_history_purge(self):
        """Recompute the top domains and drop cached snapshots after a purge."""
        with self.telemetry_lock:
            for field, attribute in (("blocked", "top_blocked_domain"), ("allowed", "top_allowed_domain")):
                domain, count = min(
                    ((d, c[field]) for d, c in self.domain_action_counts.items() if c[field] > 0),
                    key=lambda item: (-item[1], item[0]),
                    default=("", 0),
                )
                setattr(self, attribute, {"domain": domain, "count": count})
        with self._live_snapshot_cache_lock:
            self._live_snapshot_cache = None
            self._live_snapshot_cache_ts = 0.0

    def get_live_telemetry_snapshot(self):
        with self._live_snapshot_cache_lock:
            now_mono = time.monotonic()
            if (self._live_snapshot_cache is not None
                    and now_mono - self._live_snapshot_cache_ts < 0.75):
                return dict(self._live_snapshot_cache)
            snapshot = self._build_live_telemetry_snapshot()
            self._live_snapshot_cache = snapshot
            self._live_snapshot_cache_ts = now_mono
            return dict(snapshot)

    def _build_live_telemetry_snapshot(self):
        verdict_cnt = int(self._get_blocking_verdict_count_fn() or 0) if callable(self._get_blocking_verdict_count_fn) else 0
        with self.telemetry_lock:
            recent = []
            for r in self.recent_queries:
                item = dict(r)
                cip = item.get("client_ip") or ""
                if "subnet_label" not in item and self.subnet_policy_engine is not None:
                    sp = self.subnet_policy_engine.match_ip(cip)
                    item["subnet_label"] = sp.get("label") if sp else ""
                    item["subnet_cidr"] = sp.get("cidr") if sp else ""
                    item["subnet_mode"] = sp.get("policy_mode") if sp else ""
                dtype, dlabel = self.lookup_client_device_meta_fast(cip)
                item["device_type"] = dtype
                item["device_label"] = dlabel
                recent.append(item)
            return {
                "total_queries": self.total_queries,
                "total_blocked": self.total_blocked,
                "ai_blocked": self.ai_blocked,
                "total_verdicts": verdict_cnt,
                "action_counts": dict(self.action_counts),
                "client_counts": dict(self.client_counts),
                "client_action_counts": {
                    ip: {**counts, "actions": dict(counts.get("actions") or {})}
                    for ip, counts in self.client_action_counts.items()
                },
                "top_domain_action_counts": {
                    "blocked": dict(self.top_blocked_domain),
                    "allowed": dict(self.top_allowed_domain),
                },
                "client_last_seen": dict(self.client_last_seen),
                "all_clients": sorted(self.all_clients),
                "recent_queries": recent,
            }

    def get_domain_action_rankings(self, action):
        field = "blocked" if action == "blocked" else "allowed" if action == "allowed" else ""
        if not field:
            return None
        with self.telemetry_lock:
            rankings = [
                {"domain": domain, "count": int(counts.get(field) or 0), "type": f"{field.title()} domain"}
                for domain, counts in self.domain_action_counts.items()
                if int(counts.get(field) or 0) > 0
            ]
        rankings.sort(key=lambda item: (-item["count"], item["domain"]))
        return rankings

    # ---- 2. Upstream Latency & Servfail Recording ----
    def record_upstream_latency_ms(self, elapsed_ms):
        now = time.time()
        val = max(0.1, round(float(elapsed_ms), 2))
        with self.vitals_lock:
            self.last_upstream_latency_ms = val
            self.upstream_latencies_ms.append((now, val))

    def record_upstream_servfail(self):
        now = time.time()
        with self.vitals_lock:
            self.upstream_servfails.append(now)

    # ---- 3. Live DNS metrics and anomaly detector ----
    def _read_cpu_temp_celsius(self):
        for thermal_path in (
            "/sys/class/thermal/thermal_zone0/temp",
            "/sys/devices/virtual/thermal/thermal_zone0/temp",
        ):
            if os.path.exists(thermal_path):
                try:
                    with open(thermal_path, "r", encoding="utf-8") as f:
                        raw = float(f.read().strip())
                    val = raw / 1000.0 if raw > 200.0 else raw
                    if 0.0 < val < 150.0:
                        return round(val, 1)
                except Exception:
                    pass
        if psutil is not None and hasattr(psutil, "sensors_temperatures"):
            try:
                temps = psutil.sensors_temperatures() or {}
                for entries in temps.values():
                    for entry in entries:
                        cur = getattr(entry, "current", None)
                        if cur is not None and 0.0 < float(cur) < 150.0:
                            return round(float(cur), 1)
            except Exception:
                pass
        return None

    def sample_vitals_sync(self):
        """Sample only live dashboard and anomaly metrics; host inventory charts were removed."""
        now = time.time()
        cpu_temp_c = self._read_cpu_temp_celsius()
        load_avg_1m = 0.0
        try:
            if hasattr(os, "getloadavg"):
                load_avg_1m = round(float(os.getloadavg()[0]), 2)
        except Exception:
            pass

        with self.vitals_lock:
            prev_ts = self.vitals_history[-1]["ts"] if self.vitals_history else now - 1.0
            dt = max(0.25, min(5.0, now - prev_ts))

            cutoff_60s = now - 60.0
            while self.rolling_60s_events and self.rolling_60s_events[0][0] < cutoff_60s:
                self.rolling_60s_events.popleft()
            while self.upstream_latencies_ms and self.upstream_latencies_ms[0][0] < cutoff_60s:
                self.upstream_latencies_ms.popleft()
            while self.upstream_servfails and self.upstream_servfails[0] < cutoff_60s:
                self.upstream_servfails.popleft()

            recent_1s_total = 0
            recent_1s_blocked = 0
            cutoff_1s = now - max(1.0, dt)
            for ev in reversed(self.rolling_60s_events):
                if ev[0] < cutoff_1s:
                    break
                recent_1s_total += 1
                if ev[3]:
                    recent_1s_blocked += 1
            qps = round(recent_1s_total / max(1.0, dt), 2)
            blocked_qps = round(recent_1s_blocked / max(1.0, dt), 2)

            recent_latency_sum = 0.0
            recent_latency_count = 0
            for ts_latency, latency in reversed(self.upstream_latencies_ms):
                if ts_latency < now - 15.0:
                    break
                recent_latency_sum += latency
                recent_latency_count += 1
            if recent_latency_count:
                avg_latency_ms = round(recent_latency_sum / recent_latency_count, 1)
            else:
                avg_latency_ms = round(self.last_upstream_latency_ms, 1)
            upstream_latency_ts = self.upstream_latencies_ms[-1][0] if self.upstream_latencies_ms else 0.0

            sample = {
                "ts": round(now, 3),
                "cpu_temp_c": cpu_temp_c,
                "load_avg": load_avg_1m,
                "qps": qps,
                "blocked_qps": blocked_qps,
                "latency_ms": avg_latency_ms,
                "upstream_latency_ts": upstream_latency_ts,
            }
            self.vitals_history.append(sample)
            self.evaluate_anomalies_in_memory_locked(now)
        self._maybe_log_cache_summary(now)
        return sample

    def _maybe_log_cache_summary(self, now):
        """Sample cumulative cache counters at most once per minute off the DNS path."""
        if self.operational_log is None or not callable(self._get_cache_stats_fn):
            return
        if now - self._last_cache_event_at < 60.0:
            return
        self._last_cache_event_at = now
        try:
            stats = self._get_cache_stats_fn() or {}
            values = {
                str(key): int(value)
                for key, value in stats.items()
                if isinstance(value, (int, float)) and str(key) in ("hits", "misses", "optimistic_hits", "size")
            }
        except Exception:
            return
        if values == self._last_cache_event_values:
            return
        self._last_cache_event_values = values
        self.operational_log.record_event(
            "cache_summary", "DNS cache activity snapshot", severity="INFO", details=values, timestamp=now
        )

    def evaluate_anomalies_in_memory_locked(self, now):
        expired_dismissals = [aid for aid, exp in self.dismissed_anomalies.items() if exp <= now]
        for aid in expired_dismissals:
            self.dismissed_anomalies.pop(aid, None)

        ip_map = {}
        if self.client_manager is not None:
            try:
                ip_map = self.client_manager.get_ip_client_map(active_window_sec=900.0)
            except Exception:
                ip_map = {}

        client_qpm = {}
        client_meta = {}
        blocked_pair_counts = {}

        for ev in self.rolling_60s_events:
            cip = ev[1]
            dom = ev[2]
            is_blk = ev[3]
            nip = normalize_ip(cip)
            if not nip:
                continue
            cinfo = ip_map.get(nip)
            disp = (cinfo.get("display_name") if cinfo else "") or nip
            ckey = canonical_client_key(disp, nip)
            if ckey not in client_meta:
                primary_ip = (cinfo.get("last_ip") if cinfo else "") or nip
                client_meta[ckey] = {"display_name": disp, "client_ip": primary_ip}
            client_qpm[ckey] = client_qpm.get(ckey, 0) + 1
            if is_blk and dom:
                pair_key = (ckey, dom)
                blocked_pair_counts[pair_key] = blocked_pair_counts.get(pair_key, 0) + 1

        detected = []

        if self.tunneling_detector is not None:
            try:
                for tun_alert in self.tunneling_detector.get_active_anomalies_60s(client_manager=self.client_manager):
                    if tun_alert["id"] not in self.dismissed_anomalies:
                        detected.append(tun_alert)
            except Exception:
                pass

        for ckey, qpm in sorted(client_qpm.items(), key=lambda kv: kv[1], reverse=True):
            base = self.client_baseline_qpm.get(ckey, 6.0)
            meta = client_meta.get(ckey, {"display_name": ckey, "client_ip": ckey})
            if qpm >= 30 and qpm >= 5.0 * base:
                aid = f"spike:{ckey}"
                ratio = round(qpm / max(1.0, base), 1)
                detail_str = f"Query rate jumped to {qpm}/min (baseline ~{max(1, int(round(base)))}/min)"
                if aid not in self.dismissed_anomalies:
                    detected.append({
                        "id": aid,
                        "type": "client_spike",
                        "severity": "warn",
                        "title": "Client Query Spike",
                        "client_key": ckey,
                        "client_name": meta["display_name"],
                        "client_ip": meta["client_ip"],
                        "domain": "",
                        "metric": f"{qpm} q/min ({ratio}× baseline)",
                        "detail": detail_str,
                        "timestamp": round(now, 1),
                    })
                self._emit_siem_event(
                    event_type="query_spike",
                    severity="MEDIUM",
                    client_ip=meta["client_ip"],
                    domain="",
                    details={
                        "subtype": "client_query_spike",
                        "client_name": meta["display_name"],
                        "qpm": qpm,
                        "baseline_qpm": round(base, 1),
                        "multiplier": ratio,
                        "detail": detail_str,
                    },
                    cooldown_sec=60.0,
                )
            else:
                next_base = 0.92 * base + 0.08 * max(4.0, float(qpm))
                self.client_baseline_qpm[ckey] = max(4.0, min(120.0, next_base))

        for (ckey, dom), cnt in sorted(blocked_pair_counts.items(), key=lambda kv: kv[1], reverse=True):
            if cnt >= 40:
                aid = f"beacon:{ckey}:{dom}"
                meta = client_meta.get(ckey, {"display_name": ckey, "client_ip": ckey})
                detail_str = f"Repeatedly hammering blocked domain {dom} ({cnt} blocked attempts in 60s)"
                if aid not in self.dismissed_anomalies:
                    detected.append({
                        "id": aid,
                        "type": "blocked_beaconing",
                        "severity": "danger",
                        "title": "Blocked Domain Beaconing",
                        "client_key": ckey,
                        "client_name": meta["display_name"],
                        "client_ip": meta["client_ip"],
                        "domain": dom,
                        "metric": f"{cnt} blocked / 60s",
                        "detail": detail_str,
                        "timestamp": round(now, 1),
                    })
                self._emit_siem_event(
                    event_type="query_spike",
                    severity="HIGH",
                    client_ip=meta["client_ip"],
                    domain=dom,
                    details={
                        "subtype": "blocked_beaconing_loop",
                        "client_name": meta["display_name"],
                        "blocked_attempts_60s": cnt,
                        "detail": detail_str,
                    },
                    cooldown_sec=60.0,
                )

        lats_60s = [lat for _, lat in self.upstream_latencies_ms]
        avg_lat_60s = (sum(lats_60s) / len(lats_60s)) if lats_60s else 0.0
        servfail_60s = len(self.upstream_servfails)
        if (len(lats_60s) >= 2 and avg_lat_60s > 300.0) or servfail_60s >= 5:
            aid = "upstream:surge"
            if aid not in self.dismissed_anomalies:
                if servfail_60s >= 5:
                    detail_txt = f"Upstream SERVFAIL error surge ({servfail_60s} failures in 60s, avg latency {round(avg_lat_60s, 1)} ms)"
                else:
                    detail_txt = f"Rolling upstream resolution latency spiked to {round(avg_lat_60s, 1)} ms (> 300 ms threshold)"
                detected.append({
                    "id": aid,
                    "type": "upstream_surge",
                    "severity": "danger" if servfail_60s >= 5 else "warn",
                    "title": "Upstream Latency / Error Surge",
                    "client_key": "",
                    "client_name": "",
                    "client_ip": "",
                    "domain": "",
                    "metric": f"{round(avg_lat_60s, 1)} ms • {servfail_60s} SERVFAIL",
                    "detail": detail_txt,
                    "timestamp": round(now, 1),
                })

        dns_settings = self._get_dns_settings_fn() if callable(self._get_dns_settings_fn) else {}
        if bool(dns_settings.get("geo_lock_enabled", False)) and self.policy_engine is not None:
            with self.policy_engine.geo_lock:
                blocked_geos = list(self.policy_engine.geo_blocked_upstreams)
            if blocked_geos:
                aid = "security:geofence_block"
                allowed_cc = str(dns_settings.get("allowed_country_code") or "US").upper()
                b_labels = ", ".join(f"{g['label']} ({g['country_code']})" for g in blocked_geos[:3])
                detail_geo = f"Blocked non-{allowed_cc} upstream(s): {b_labels}"
                if aid not in self.dismissed_anomalies:
                    detected.append({
                        "id": aid,
                        "type": "geofence_block",
                        "severity": "danger",
                        "title": "Upstream Blocked by Country Geofence",
                        "client_key": "",
                        "client_name": "",
                        "client_ip": "",
                        "domain": "",
                        "metric": f"Locked to {allowed_cc}",
                        "detail": detail_geo,
                        "timestamp": round(now, 1),
                    })
                for g in blocked_geos[:3]:
                    self._emit_siem_event(
                        event_type="geo_violation",
                        severity="HIGH",
                        client_ip=g.get("host") or "",
                        domain=g.get("label") or "",
                        details={
                            "upstream_country": g.get("country_code"),
                            "allowed_country": allowed_cc,
                            "org": g.get("org") or "",
                            "reason": g.get("status_reason") or detail_geo,
                        },
                        cooldown_sec=120.0,
                    )

        self.active_anomalies = detected[:8]
        if self.operational_log is not None and (len(lats_60s) >= 2 and avg_lat_60s > 300.0 or servfail_60s >= 5):
            if now - self._last_upstream_alert_at >= 60.0:
                self._last_upstream_alert_at = now
                self.operational_log.record_event(
                    "upstream_latency" if servfail_60s < 5 else "upstream_failure",
                    "Upstream latency is elevated" if servfail_60s < 5 else "Repeated upstream SERVFAIL responses",
                    severity="WARNING" if servfail_60s < 5 else "ERROR",
                    details={"average_latency_ms": round(avg_lat_60s, 1), "servfail_count_60s": servfail_60s},
                    timestamp=now,
                )

    def dismiss_anomaly(self, anomaly_id, ttl_sec=300.0):
        aid = (anomaly_id or "").strip()
        if not aid:
            return False
        now = time.time()
        with self.vitals_lock:
            self.dismissed_anomalies[aid] = now + float(ttl_sec)
            self.active_anomalies = [a for a in self.active_anomalies if a.get("id") != aid]
        return True

    def get_60s_chart_histories(self):
        now = time.time()
        now_sec = int(now)
        start_sec = now_sec - 59

        ip_map = {}
        if self.client_manager is not None:
            try:
                ip_map = self.client_manager.get_ip_client_map(active_window_sec=900.0)
            except Exception:
                ip_map = {}

        action_buckets = {
            s: {"ts": s, "allow": 0, "block_ai": 0, "block_static": 0}
            for s in range(start_sec, now_sec + 1)
        }
        client_buckets = {
            s: {"ts": s, "clients": {}}
            for s in range(start_sec, now_sec + 1)
        }

        with self.vitals_lock:
            cutoff_60s = now - 60.0
            while self.rolling_60s_events and self.rolling_60s_events[0][0] < cutoff_60s:
                self.rolling_60s_events.popleft()
            events_snap = list(self.rolling_60s_events)

        for ev in events_snap:
            ev_ts = int(ev[0])
            if ev_ts < start_sec or ev_ts > now_sec:
                continue
            cip = normalize_ip(ev[1])
            act_s = ev[4] if len(ev) > 4 else ("block_static" if ev[3] else "allow")

            ab = action_buckets.get(ev_ts)
            if ab is not None:
                if act_s == "block_ai":
                    ab["block_ai"] += 1
                elif "block" in act_s:
                    ab["block_static"] += 1
                else:
                    ab["allow"] += 1

            if cip:
                cinfo = ip_map.get(cip)
                disp = (cinfo.get("display_name") if cinfo else "") or cip
                ckey = canonical_client_key(disp, cip)
                cb = client_buckets.get(ev_ts)
                if cb is not None and ckey:
                    cb["clients"][ckey] = cb["clients"].get(ckey, 0) + 1

        actions_list = [action_buckets[s] for s in range(start_sec, now_sec + 1)]
        clients_list = [client_buckets[s] for s in range(start_sec, now_sec + 1)]

        with self.vitals_lock:
            self.query_actions_history.clear()
            self.query_actions_history.extend(actions_list)
            self.client_activity_history.clear()
            self.client_activity_history.extend(clients_list)

        return actions_list, clients_list

    def get_telemetry_vitals_snapshot(self):
        with self._vitals_snapshot_cache_lock:
            now_mono = time.monotonic()
            if (self._vitals_snapshot_cache is not None
                    and now_mono - self._vitals_snapshot_cache_ts < 0.75):
                snapshot = dict(self._vitals_snapshot_cache)
                snapshot["latest"] = dict(snapshot.get("latest") or {})
                return snapshot
            snapshot = self._build_telemetry_vitals_snapshot()
            self._vitals_snapshot_cache = snapshot
            self._vitals_snapshot_cache_ts = now_mono
            result = dict(snapshot)
            result["latest"] = dict(result.get("latest") or {})
            return result

    def _build_telemetry_vitals_snapshot(self):
        now = time.time()
        need_sample = False
        with self.vitals_lock:
            if not self.vitals_history or (now - self.vitals_history[-1]["ts"]) >= 1.2:
                if not self.vitals_sampling_in_progress:
                    self.vitals_sampling_in_progress = True
                    need_sample = True

        if need_sample:
            def _bg_sample():
                try:
                    self.sample_vitals_sync()
                finally:
                    with self.vitals_lock:
                        self.vitals_sampling_in_progress = False
            threading.Thread(target=_bg_sample, daemon=True).start()

        actions_hist, clients_hist = self.get_60s_chart_histories()

        with self.vitals_lock:
            latest = dict(self.vitals_history[-1]) if self.vitals_history else {}
            if actions_hist:
                latest["action_qps"] = actions_hist[-1]
            if clients_hist:
                latest["client_qps"] = clients_hist[-1].get("clients", {})
            anomalies = list(self.active_anomalies)
        return {
            "latest": latest,
            "query_actions_history": actions_hist,
            "client_activity_history": clients_hist,
            "anomalies": anomalies,
        }

    async def vitals_sampler_loop(self, interval=1.0):
        logger.info("Bastion live DNS and resolver metrics sampler started.")
        while True:
            await asyncio.sleep(interval)
            try:
                await asyncio.to_thread(self.sample_vitals_sync)
            except Exception as e:
                logger.debug("Error in vitals sampler loop: %s", e)
