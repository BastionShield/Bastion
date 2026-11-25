import ipaddress
import json
import logging
import os
import sqlite3
import threading
import time
import uuid
from collections import deque
from contextlib import closing
from core.outbound_safety import validate_http_url

logger = logging.getLogger("BastionEnterprise")

VALID_SIEM_PROTOCOLS = ("json_webhook", "syslog_udp", "syslog_tcp")
VALID_SIEM_EVENTS = ("perimeter_drop", "tunneling_alert", "query_spike", "geo_violation")
VALID_SUBNET_MODES = ("strict_block", "standard", "bypass", "audit_only")

DEFAULT_ENTERPRISE_CONFIG = {
    "siem_enabled": False,
    "siem_webhook_url": "",
    "siem_syslog_host": "",
    "siem_syslog_port": 514,
    "siem_protocol": "json_webhook",
    "siem_event_mask": ["perimeter_drop", "tunneling_alert", "query_spike", "geo_violation"],
    "tunneling_enabled": False,
    "tunneling_entropy_threshold": 3.8,
    "tunneling_min_length": 45,
    "tunneling_auto_isolate": False,
}


def ensure_enterprise_schema(sconn):
    """
    Ensures Phase 7 Enterprise & Defense Suite tables exist inside `shield.db`:
      1. `enterprise_config` (key-value store for SIEM & Tunneling settings)
      2. `subnet_policies` (Multi-VLAN / CIDR policy mapping table)
      3. `tunneling_detections` (Persisted high-entropy / DNS exfiltration events)
    """
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS enterprise_config (
            key TEXT PRIMARY KEY,
            value TEXT
        )
    """)

    sconn.execute("""
        CREATE TABLE IF NOT EXISTS subnet_policies (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            cidr TEXT UNIQUE NOT NULL,
            label TEXT NOT NULL DEFAULT '',
            policy_mode TEXT NOT NULL DEFAULT 'standard',
            block_telemetry INTEGER NOT NULL DEFAULT 0,
            created_at REAL NOT NULL DEFAULT 0
        )
    """)
    sconn.execute("CREATE INDEX IF NOT EXISTS idx_subnet_policies_cidr ON subnet_policies(cidr)")

    sconn.execute("""
        CREATE TABLE IF NOT EXISTS tunneling_detections (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id TEXT,
            timestamp REAL NOT NULL,
            client_ip TEXT NOT NULL DEFAULT '',
            domain TEXT NOT NULL DEFAULT '',
            subdomain TEXT NOT NULL DEFAULT '',
            entropy REAL NOT NULL DEFAULT 0.0,
            sub_length INTEGER NOT NULL DEFAULT 0,
            reason TEXT NOT NULL DEFAULT '',
            isolated INTEGER NOT NULL DEFAULT 0
        )
    """)
    det_cols = {r[1].lower() for r in sconn.execute("PRAGMA table_info(tunneling_detections)").fetchall()}
    if "event_id" not in det_cols:
        sconn.execute("ALTER TABLE tunneling_detections ADD COLUMN event_id TEXT")
    for row in sconn.execute("SELECT id FROM tunneling_detections WHERE event_id IS NULL OR event_id = ''").fetchall():
        sconn.execute("UPDATE tunneling_detections SET event_id = ? WHERE id = ?", (uuid.uuid4().hex, int(row[0])))
    sconn.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_tunneling_event_id ON tunneling_detections(event_id)")
    sconn.execute("CREATE INDEX IF NOT EXISTS idx_tunneling_ts ON tunneling_detections(timestamp DESC)")


class EnterpriseManager:
    """
    Manages Phase 7 Enterprise & Defense Suite state in memory and persists
    changes to `data/shield.db` with WAL concurrency.
    """
    def __init__(self, shield_db_path="data/shield.db"):
        self.shield_db_path = os.path.abspath(shield_db_path)
        self._lock = threading.RLock()
        self.config = dict(DEFAULT_ENTERPRISE_CONFIG)
        self.subnets = []
        self.recent_detections = deque(maxlen=100)
        self._subnet_listeners = []
        self._det_write_queue = deque(maxlen=1000)
        self._det_write_event = threading.Event()
        self._det_worker_started = False
        self._det_queue_lock = threading.RLock()
        self._det_inflight = set()
        self._det_tombstones = set()
        self.operational_log = None
        self._init_and_load()
        self._start_detection_db_worker()

    def register_subnet_change_listener(self, callback):
        if callable(callback) and callback not in self._subnet_listeners:
            self._subnet_listeners.append(callback)

    def _notify_subnet_listeners(self):
        for cb in list(self._subnet_listeners):
            try:
                cb()
            except Exception as e:
                logger.debug("Subnet change listener error: %s", e)

    def _get_shield_conn(self):
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        conn = sqlite3.connect(self.shield_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_and_load(self):
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_enterprise_schema(sconn)
                    raw_cfg = {
                        r["key"]: r["value"]
                        for r in sconn.execute("SELECT key, value FROM enterprise_config WHERE key IS NOT NULL").fetchall()
                    }
                    if not raw_cfg:
                        self._write_config_rows(sconn, self.config)
                    else:
                        self.config = self._deserialize_config(raw_cfg)

                    subnet_rows = sconn.execute(
                        "SELECT id, cidr, label, policy_mode, block_telemetry, created_at "
                        "FROM subnet_policies ORDER BY id ASC"
                    ).fetchall()
                    self.subnets = [self._format_subnet_row(r) for r in subnet_rows]

                    det_rows = sconn.execute(
                        "SELECT id, event_id, timestamp, client_ip, domain, subdomain, entropy, sub_length, reason, isolated "
                        "FROM tunneling_detections ORDER BY id DESC LIMIT 100"
                    ).fetchall()
                    self.recent_detections.clear()
                    for r in det_rows:
                        d = dict(r)
                        d["isolated"] = bool(int(d.get("isolated") or 0))
                        d["entropy"] = round(float(d.get("entropy") or 0.0), 2)
                        self.recent_detections.append(d)
        except Exception as e:
            logger.error("Failed initializing EnterpriseManager from shield.db: %s", e)

    def _start_detection_db_worker(self):
        if self._det_worker_started:
            return
        self._det_worker_started = True
        t = threading.Thread(target=self._detection_db_worker_loop, daemon=True)
        t.start()

    def _detection_db_worker_loop(self):
        while True:
            self._det_write_event.wait(timeout=2.5)
            self._det_write_event.clear()
            batch = []
            with self._det_queue_lock:
                while self._det_write_queue and len(batch) < 100:
                    row = self._det_write_queue.popleft()
                    batch.append(row)
                    self._det_inflight.add(row[0])
            if not batch:
                continue
            try:
                with self._det_queue_lock:
                    tombstones = set(self._det_tombstones)
                pending = [row for row in batch if row[0] not in tombstones]
                with closing(self._get_shield_conn()) as sconn:
                    with sconn:
                        ensure_enterprise_schema(sconn)
                        if pending:
                            sconn.executemany(
                                "INSERT OR IGNORE INTO tunneling_detections "
                                "(event_id, timestamp, client_ip, domain, subdomain, entropy, sub_length, reason, isolated) "
                                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                pending,
                            )
                        sconn.execute(
                            "DELETE FROM tunneling_detections WHERE id NOT IN ("
                            "SELECT id FROM tunneling_detections ORDER BY id DESC LIMIT 500"
                            ")"
                        )
                with self._det_queue_lock:
                    deleted_after_insert = [row[0] for row in batch if row[0] in self._det_tombstones]
                if deleted_after_insert:
                    placeholders = ",".join("?" for _ in deleted_after_insert)
                    with closing(self._get_shield_conn()) as sconn:
                        with sconn:
                            sconn.execute(f"DELETE FROM tunneling_detections WHERE event_id IN ({placeholders})", deleted_after_insert)
            except Exception as e:
                logger.debug("Background tunneling_detections write error: %s", e)
            finally:
                with self._det_queue_lock:
                    for row in batch:
                        self._det_inflight.discard(row[0])
                        self._det_tombstones.discard(row[0])

    def record_tunneling_detection(self, det):
        if not isinstance(det, dict):
            return
        row_obj = {
            "event_id": uuid.uuid4().hex,
            "timestamp": float(det.get("timestamp") or time.time()),
            "client_ip": str(det.get("client_ip") or ""),
            "domain": str(det.get("domain") or ""),
            "subdomain": str(det.get("subdomain") or ""),
            "entropy": round(float(det.get("entropy") or 0.0), 2),
            "sub_length": int(det.get("sub_length") or 0),
            "reason": str(det.get("reason") or "High-entropy subdomain"),
            "isolated": bool(det.get("isolated", False)),
        }
        with self._lock:
            self.recent_detections.appendleft(row_obj)
            with self._det_queue_lock:
                self._det_write_queue.append((
                    row_obj["event_id"],
                    row_obj["timestamp"],
                    row_obj["client_ip"],
                    row_obj["domain"],
                    row_obj["subdomain"],
                    row_obj["entropy"],
                    row_obj["sub_length"],
                    row_obj["reason"],
                    1 if row_obj["isolated"] else 0,
                ))
        if self.operational_log is not None:
            self.operational_log.record_event(
                "tunneling_alert", row_obj["reason"], severity="HIGH",
                client_ip=row_obj["client_ip"], domain=row_obj["domain"],
                details={"entropy": row_obj["entropy"], "subdomain_length": row_obj["sub_length"], "isolated": row_obj["isolated"]},
                timestamp=row_obj["timestamp"],
            )
        self._start_detection_db_worker()
        self._det_write_event.set()

    def delete_tunneling_detection(self, event_id):
        clean_id = str(event_id or "").strip()
        if not clean_id:
            return False
        with self._lock:
            self.recent_detections = deque(
                (row for row in self.recent_detections if str(row.get("event_id") or "") != clean_id),
                maxlen=100,
            )
            with self._det_queue_lock:
                self._det_write_queue = deque(
                    (row for row in self._det_write_queue if row[0] != clean_id),
                    maxlen=1000,
                )
                in_flight = clean_id in self._det_inflight
                if in_flight:
                    self._det_tombstones.add(clean_id)
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_enterprise_schema(sconn)
                    sconn.execute("DELETE FROM tunneling_detections WHERE event_id = ?", (clean_id,))
            return True
        except Exception as e:
            logger.error("Failed deleting tunneling detection %s: %s", clean_id, e)
            return False

    @staticmethod
    def _deserialize_config(raw_map):
        cfg = dict(DEFAULT_ENTERPRISE_CONFIG)
        for k, def_val in DEFAULT_ENTERPRISE_CONFIG.items():
            if k not in raw_map or raw_map[k] is None:
                continue
            raw_v = raw_map[k]
            try:
                if isinstance(def_val, bool):
                    if isinstance(raw_v, str):
                        cfg[k] = raw_v.strip().lower() in ("1", "true", "yes", "on")
                    else:
                        cfg[k] = bool(raw_v)
                elif isinstance(def_val, int):
                    cfg[k] = int(float(raw_v))
                elif isinstance(def_val, float):
                    cfg[k] = round(float(raw_v), 2)
                elif isinstance(def_val, list):
                    parsed = json.loads(raw_v) if isinstance(raw_v, str) else list(raw_v)
                    if isinstance(parsed, list):
                        cfg[k] = [str(x).strip() for x in parsed if str(x).strip() in VALID_SIEM_EVENTS]
                else:
                    cfg[k] = str(raw_v).strip()
            except Exception:
                cfg[k] = def_val
        return cfg

    @staticmethod
    def _write_config_rows(sconn, cfg_dict):
        rows = []
        for k, v in cfg_dict.items():
            if isinstance(v, (list, dict)):
                val_str = json.dumps(v)
            elif isinstance(v, bool):
                val_str = "1" if v else "0"
            else:
                val_str = str(v)
            rows.append((k, val_str))
        sconn.executemany(
            "INSERT OR REPLACE INTO enterprise_config (key, value) VALUES (?, ?)",
            rows
        )

    @staticmethod
    def _format_subnet_row(r):
        d = dict(r)
        cidr_str = str(d.get("cidr") or "").strip()
        prefix_len = 0
        ip_ver = 4
        try:
            net = ipaddress.ip_network(cidr_str, strict=False)
            cidr_str = str(net)
            prefix_len = int(net.prefixlen)
            ip_ver = int(net.version)
        except ValueError:
            pass
        return {
            "id": int(d["id"]),
            "cidr": cidr_str,
            "label": str(d.get("label") or "").strip() or cidr_str,
            "policy_mode": str(d.get("policy_mode") or "standard").strip().lower(),
            "block_telemetry": bool(int(d.get("block_telemetry") or 0)),
            "created_at": float(d.get("created_at") or 0.0),
            "prefix_len": prefix_len,
            "ip_version": ip_ver,
        }

    def get_config(self):
        with self._lock:
            out = dict(self.config)
            out["siem_event_mask"] = list(self.config.get("siem_event_mask") or [])
            out["tunneling_detections"] = list(self.recent_detections)[:50]
            return out

    def update_config(self, payload):
        if not isinstance(payload, dict):
            return False, "Invalid configuration payload"

        with self._lock:
            nxt = dict(self.config)

            if "siem_enabled" in payload:
                nxt["siem_enabled"] = bool(payload["siem_enabled"])

            if "siem_webhook_url" in payload:
                url_val = str(payload.get("siem_webhook_url") or "").strip()
                if url_val:
                    try:
                        validate_http_url(url_val, allow_private=True, resolve_host=False)
                    except ValueError as exc:
                        return False, str(exc)
                nxt["siem_webhook_url"] = url_val

            if "siem_syslog_host" in payload:
                nxt["siem_syslog_host"] = str(payload.get("siem_syslog_host") or "").strip()

            if "siem_syslog_port" in payload and payload["siem_syslog_port"] is not None:
                try:
                    p = int(float(payload["siem_syslog_port"]))
                    if not (1 <= p <= 65535):
                        return False, "Syslog port must be between 1 and 65535"
                    nxt["siem_syslog_port"] = p
                except (ValueError, TypeError):
                    return False, "Invalid syslog port number"

            if "siem_protocol" in payload:
                proto = str(payload.get("siem_protocol") or "json_webhook").strip().lower()
                if proto not in VALID_SIEM_PROTOCOLS:
                    return False, f"Invalid SIEM protocol '{proto}'"
                nxt["siem_protocol"] = proto

            if "siem_event_mask" in payload:
                raw_mask = payload["siem_event_mask"]
                if isinstance(raw_mask, list):
                    nxt["siem_event_mask"] = [
                        str(x).strip().lower()
                        for x in raw_mask
                        if str(x).strip().lower() in VALID_SIEM_EVENTS
                    ]
                elif isinstance(raw_mask, str):
                    nxt["siem_event_mask"] = [
                        x.strip().lower()
                        for x in raw_mask.split(",")
                        if x.strip().lower() in VALID_SIEM_EVENTS
                    ]

            if "tunneling_enabled" in payload:
                nxt["tunneling_enabled"] = bool(payload["tunneling_enabled"])

            if "tunneling_entropy_threshold" in payload and payload["tunneling_entropy_threshold"] is not None:
                try:
                    eth = round(float(payload["tunneling_entropy_threshold"]), 2)
                    nxt["tunneling_entropy_threshold"] = max(2.5, min(5.0, eth))
                except (ValueError, TypeError):
                    return False, "Invalid Shannon entropy threshold"

            if "tunneling_min_length" in payload and payload["tunneling_min_length"] is not None:
                try:
                    mlen = int(float(payload["tunneling_min_length"]))
                    nxt["tunneling_min_length"] = max(12, min(250, mlen))
                except (ValueError, TypeError):
                    return False, "Invalid minimum subdomain length"

            if "tunneling_auto_isolate" in payload:
                nxt["tunneling_auto_isolate"] = bool(payload["tunneling_auto_isolate"])

            try:
                with closing(self._get_shield_conn()) as sconn:
                    with sconn:
                        ensure_enterprise_schema(sconn)
                        self._write_config_rows(sconn, nxt)
            except Exception as e:
                logger.error("Failed saving enterprise_config to shield.db: %s", e)
                return False, f"Database error: {e}"

            self.config = nxt
            return True, self.get_config()

    def get_subnets(self):
        with self._lock:
            out = list(self.subnets)
            out.sort(key=lambda s: (-int(s.get("prefix_len") or 0), s.get("cidr") or ""))
            return out

    def upsert_subnet(self, payload):
        if not isinstance(payload, dict):
            return False, "Invalid subnet payload"

        raw_cidr = str(payload.get("cidr") or "").strip()
        if not raw_cidr:
            return False, "CIDR subnet is required (e.g. 192.168.50.0/24 or fd00:50::/64)"

        try:
            net_obj = ipaddress.ip_network(raw_cidr, strict=False)
            norm_cidr = str(net_obj)
        except ValueError as e:
            return False, f"Invalid IPv4/IPv6 CIDR notation '{raw_cidr}': {e}"

        label = str(payload.get("label") or "").strip()
        if not label:
            return False, "VLAN / Subnet label is required (e.g. IoT VLAN)"

        mode = str(payload.get("policy_mode") or "standard").strip().lower()
        if mode not in VALID_SUBNET_MODES:
            return False, f"Invalid policy_mode '{mode}' (expected one of {', '.join(VALID_SUBNET_MODES)})"

        block_tel = 1 if bool(payload.get("block_telemetry", False)) else 0
        sub_id = payload.get("id")
        now = time.time()

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_enterprise_schema(sconn)
                    if sub_id is not None and str(sub_id).strip() != "":
                        sid = int(sub_id)
                        dup = sconn.execute(
                            "SELECT id FROM subnet_policies WHERE cidr = ? AND id != ?",
                            (norm_cidr, sid)
                        ).fetchone()
                        if dup:
                            return False, f"Subnet '{norm_cidr}' already exists in policy table"
                        cur = sconn.execute(
                            "UPDATE subnet_policies SET cidr = ?, label = ?, policy_mode = ?, block_telemetry = ? WHERE id = ?",
                            (norm_cidr, label, mode, block_tel, sid)
                        )
                        if cur.rowcount == 0:
                            sconn.execute(
                                "INSERT INTO subnet_policies (id, cidr, label, policy_mode, block_telemetry, created_at) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                (sid, norm_cidr, label, mode, block_tel, now)
                            )
                    else:
                        existing = sconn.execute(
                            "SELECT id FROM subnet_policies WHERE cidr = ?",
                            (norm_cidr,)
                        ).fetchone()
                        if existing:
                            sid = int(existing["id"])
                            sconn.execute(
                                "UPDATE subnet_policies SET label = ?, policy_mode = ?, block_telemetry = ? WHERE id = ?",
                                (label, mode, block_tel, sid)
                            )
                        else:
                            sconn.execute(
                                "INSERT INTO subnet_policies (cidr, label, policy_mode, block_telemetry, created_at) "
                                "VALUES (?, ?, ?, ?, ?)",
                                (norm_cidr, label, mode, block_tel, now)
                            )

                    rows = sconn.execute(
                        "SELECT id, cidr, label, policy_mode, block_telemetry, created_at "
                        "FROM subnet_policies ORDER BY id ASC"
                    ).fetchall()
                    with self._lock:
                        self.subnets = [self._format_subnet_row(r) for r in rows]
        except Exception as e:
            logger.error("Failed upserting subnet_policies in shield.db: %s", e)
            return False, str(e)

        self._notify_subnet_listeners()
        return True, self.get_subnets()

    def delete_subnet(self, subnet_id):
        try:
            sid = int(subnet_id)
        except (ValueError, TypeError):
            return False, "Invalid subnet policy ID"

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_enterprise_schema(sconn)
                    sconn.execute("DELETE FROM subnet_policies WHERE id = ?", (sid,))
                    rows = sconn.execute(
                        "SELECT id, cidr, label, policy_mode, block_telemetry, created_at "
                        "FROM subnet_policies ORDER BY id ASC"
                    ).fetchall()
                    with self._lock:
                        self.subnets = [self._format_subnet_row(r) for r in rows]
        except Exception as e:
            logger.error("Failed deleting subnet policy #%s: %s", sid, e)
            return False, str(e)

        self._notify_subnet_listeners()
        return True, self.get_subnets()

    def clear_tunneling_detections(self):
        with self._lock:
            self.recent_detections.clear()
            with self._det_queue_lock:
                self._det_write_queue.clear()
                self._det_tombstones.update(self._det_inflight)
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_enterprise_schema(sconn)
                    sconn.execute("DELETE FROM tunneling_detections")
            return True
        except Exception as e:
            logger.error("Failed clearing tunneling_detections: %s", e)
            return False
