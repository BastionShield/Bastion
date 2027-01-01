import asyncio
import ipaddress
import json
import logging
import os
import sqlite3
import threading
import time
from collections import OrderedDict
from contextlib import closing

import dns.flags
import dns.message
import dns.opcode
import dns.rcode
import dns.rdataclass
import dns.rdatatype
import dns.rrset

from core.blocklists import BlocklistManager
from core.clients import normalize_ip, canonical_client_key
from core.enterprise import EnterpriseManager
from core.siem_exporter import SIEMExporter
from core.tunneling_detector import TunnelingDetector
from core.subnet_policy import SubnetPolicyEngine
from core.device_fingerprint import DeviceFingerprintManager, DEVICE_TYPE_BY_ID
from core.policy_engine import (
    PolicyEngine,
    UPSTREAM_PRESETS,
    KNOWN_DOT_SNI_BY_IP,
    VETTED_RESOLVER_GEO_REGISTRY,
    COUNTRY_CATALOG,
    COUNTRY_NAME_BY_CODE,
    RFC1918_AND_LOCAL_NETWORKS,
    DEFAULT_DNS_SETTINGS,
    parse_override_duration_seconds,
    parse_upstream_target,
)
from core.history_retention import HistoryRetention
from core.telemetry_engine import TelemetryEngine
from core.upstream_client import UpstreamClient
from core.operational_log import OperationalLog, OperationalLogBridge

logger = logging.getLogger("BastionResolver")


class Resolver:
    """
    Lean Port 53 Hot-Path DNS Router & Control-Plane Facade.
    Coordinates in-memory wire caching, rate limiting, PolicyEngine evaluation,
    UpstreamClient forwarding, and TelemetryEngine recording.
    """
    def __init__(
        self,
        guards,
        cache,
        upstream_ip="1.1.1.1",
        client_manager=None,
        server_ip=None,
        listen_port=53,
        enterprise_manager=None,
        siem_exporter=None,
        tunneling_detector=None,
        subnet_policy_engine=None,
        device_fingerprint=None,
    ):
        self.guards = guards
        self.cache = cache
        self.server_ip = (server_ip or "").strip()
        self.listen_port = int(listen_port or 53)
        self.client_manager = client_manager
        self.blocklist_manager = BlocklistManager(cache.db_path)

        # Enterprise, SIEM, Tunneling, Subnet & Device Fingerprint Managers
        self.enterprise_manager = enterprise_manager or EnterpriseManager(
            shield_db_path=self.blocklist_manager.shield_db_path
        )
        self.siem_exporter = siem_exporter or SIEMExporter(enterprise_manager=self.enterprise_manager)
        self.tunneling_detector = tunneling_detector or TunnelingDetector(
            enterprise_manager=self.enterprise_manager,
            siem_exporter=self.siem_exporter,
        )
        self.subnet_policy_engine = subnet_policy_engine or SubnetPolicyEngine(
            enterprise_manager=self.enterprise_manager
        )
        self.device_fingerprint = device_fingerprint or DeviceFingerprintManager(
            shield_db_path=self.blocklist_manager.shield_db_path,
            cache_db_path=cache.db_path,
            client_manager=client_manager,
        )

        # 1. Policy Engine (Perimeter, Geofencing, Overrides, Tunneling, VLAN, Blocklists)
        self.policy_engine = PolicyEngine(
            guards=self.guards,
            blocklist_manager=self.blocklist_manager,
            client_manager=self.client_manager,
            subnet_policy_engine=self.subnet_policy_engine,
            tunneling_detector=self.tunneling_detector,
            siem_exporter=self.siem_exporter,
            cache_db_path=cache.db_path,
            shield_db_path=self.blocklist_manager.shield_db_path,
        )

        self._state_lock = threading.RLock()
        self._protection_enabled = True
        self._disabled_until = None
        self._ai_enabled = True
        self._last_state_sync = 0.0
        self._state_sync_in_flight = False

        # DNS Settings & Compiled Upstream Targets
        self._settings_lock = threading.RLock()
        self.dns_settings = dict(DEFAULT_DNS_SETTINGS)
        self._upstream_targets = []
        self._upstream_servers = ["1.1.1.1", "8.8.8.8"]
        self._bootstrap_ips = ["1.1.1.1", "9.9.9.9"]
        self._conditional_target = None
        self._conditional_networks = []

        # In-Memory DNS Wire Response Cache + Hit/Miss Counters
        self._dns_cache_lock = threading.RLock()
        self._dns_wire_cache = OrderedDict()
        self._cache_hits = 0
        self._cache_misses = 0
        self._optimistic_hits = 0
        self._dns_cache_generation = 0

        # Per-Client QPS Rate Limiter state
        self._rate_limit_lock = threading.Lock()
        self._client_qps_counters = {}

        # In-Memory AI Verdict Cache
        self._verdict_cache_lock = threading.Lock()
        self._verdict_cache = {}
        self._verdict_cache_ts = 0.0
        self._verdict_refresh_inflight = False
        self._verdict_cache_generation = 0
        self._blocking_verdict_count = 0

        # Dashboard operational events use a bounded async queue. DNS handlers
        # never wait for the log database or any dashboard consumer.
        self.operational_log = OperationalLog(cache.db_path)
        self.operational_log.start()
        # Capture Bastion subsystem INFO+ records through the same non-blocking
        # queue used by DNS telemetry. The handler never writes to SQLite.
        self._operational_log_bridge = OperationalLogBridge(self.operational_log)
        for logger_name, subsystem_logger in list(logging.Logger.manager.loggerDict.items()):
            if (
                logger_name.startswith("Bastion")
                and "." not in logger_name
                and logger_name != "BastionOperationalLog"
                and isinstance(subsystem_logger, logging.Logger)
            ):
                subsystem_logger.addHandler(self._operational_log_bridge)
        self.enterprise_manager.operational_log = self.operational_log

        # 2. Telemetry Engine (Query Logging, QPS Metrics, System Vitals & Anomalies)
        self.telemetry_engine = TelemetryEngine(
            cache_db_path=cache.db_path,
            shield_db_path=self.blocklist_manager.shield_db_path,
            client_manager=self.client_manager,
            subnet_policy_engine=self.subnet_policy_engine,
            device_fingerprint=self.device_fingerprint,
            tunneling_detector=self.tunneling_detector,
            policy_engine=self.policy_engine,
            siem_exporter=self.siem_exporter,
            get_cache_stats_fn=self.get_cache_stats,
            get_verdict_fn=lambda dom: self._verdict_cache.get((dom or "").lower()),
            get_blocking_verdict_count_fn=lambda: self._blocking_verdict_count,
            get_dns_settings_fn=lambda: self.dns_settings,
        )

        # 3. Upstream Client (UDP, TCP, DoT, DoH, DNSSEC & Conditional PTR Forwarding)
        self.upstream_client = UpstreamClient(
            client_manager=self.client_manager,
            record_latency_fn=self.telemetry_engine.record_upstream_latency_ms,
            record_servfail_fn=self.telemetry_engine.record_upstream_servfail,
            record_event_fn=self.operational_log.record_event,
        )
        self.telemetry_engine.operational_log = self.operational_log

        self._sync_flags_from_db()
        self.policy_engine.load_geo_cache_from_shield_db()
        self._load_dns_settings_from_shield_db(initial_upstream=upstream_ip)
        self.policy_engine.load_temporary_bypasses_from_shield_db()
        self.policy_engine.evaluate_policy_schedules()
        self._purge_overbroad_cached_verdicts()
        self._refresh_verdict_cache()
        self.telemetry_engine.seed_telemetry_from_db(initial_verdict_domains=self._verdict_cache.keys())
        self.telemetry_engine.start_history_worker()
        # Age and record limits for saved query history. Bastion starts its purge thread.
        self.history_retention = HistoryRetention(cache.db_path, self.telemetry_engine)
        self._schedule_background_geo_verification()
        try:
            self.telemetry_engine.sample_vitals_sync()
        except Exception as e:
            logger.debug("Initial resolver metrics sample skipped: %s", e)

    @property
    def upstream_ip(self):
        with self._settings_lock:
            return self._upstream_servers[0] if self._upstream_servers else "1.1.1.1"

    @upstream_ip.setter
    def upstream_ip(self, value):
        with self._settings_lock:
            if isinstance(value, (list, tuple)):
                raw_str = ", ".join(str(x).strip() for x in value if str(x).strip())
            else:
                raw_str = str(value or "").strip()
            self.dns_settings["custom_upstreams"] = raw_str
            self._compile_runtime_dns_settings_locked()

    @property
    def _last_upstream_latency_ms(self):
        return self.telemetry_engine.last_upstream_latency_ms

    def _get_conn(self):
        conn = sqlite3.connect(self.cache.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _get_shield_conn(self):
        return self.blocklist_manager._get_shield_conn()

    def _emit_siem_event(self, event_type, severity="MEDIUM", client_ip="", domain="", details=None, cooldown_sec=15.0):
        self.policy_engine.emit_siem_event(
            event_type=event_type,
            severity=severity,
            client_ip=client_ip,
            domain=domain,
            details=details,
            cooldown_sec=cooldown_sec,
        )

    # ---- Policy Override Delegation Facade ----
    def sync_group_killswitch_override(self, group_id, enabled):
        self.policy_engine.sync_group_killswitch_override(group_id, enabled)

    def create_temporary_bypass(self, client_ip=None, group_id=None, duration="15m", reason="", override_type="bypass", **schedule):
        return self.policy_engine.create_temporary_bypass(
            client_ip=client_ip,
            group_id=group_id,
            duration=duration,
            reason=reason,
            override_type=override_type,
            **schedule,
        )

    def set_timed_service_policy(self, **kwargs):
        return self.policy_engine.set_timed_service_policy(**kwargs)

    def get_timed_service_policies(self):
        return self.policy_engine.get_timed_service_policies()

    def sync_permanent_service_policies(self, scope_type, scope_id, service_ids):
        return self.policy_engine.sync_permanent_service_policies(scope_type, scope_id, service_ids)

    def revoke_temporary_bypass(self, bypass_id):
        return self.policy_engine.revoke_temporary_bypass(bypass_id)

    def cleanup_expired_bypasses(self):
        return self.policy_engine.cleanup_expired_bypasses()

    def _run_policy_maintenance(self):
        """Expires overrides, applies schedules, and expires the Emergency DNS Lock."""
        self.policy_engine.cleanup_expired_bypasses()
        self.policy_engine.evaluate_policy_schedules()
        self.policy_engine.expire_emergency_lock_if_needed()

    async def bypass_expiry_loop(self, interval=15.0):
        logger.info("Bastion policy timer and schedule worker started.")
        while True:
            await asyncio.sleep(interval)
            try:
                # These calls use SQLite and can wait on a busy database, so they
                # run in a worker thread to keep DNS queries flowing.
                await asyncio.to_thread(self._run_policy_maintenance)
            except Exception as e:
                logger.debug("Error in override expiry worker: %s", e)

    def get_active_bypasses(self):
        return self.policy_engine.get_active_bypasses()

    # ---- Telemetry & Vitals Delegation Facade ----
    def clear_telemetry_history(self):
        self.telemetry_engine.clear_telemetry_history()

    def get_live_telemetry_snapshot(self):
        return self.telemetry_engine.get_live_telemetry_snapshot()

    def dismiss_anomaly(self, anomaly_id, ttl_sec=300.0):
        return self.telemetry_engine.dismiss_anomaly(anomaly_id, ttl_sec=ttl_sec)

    def get_60s_chart_histories(self):
        return self.telemetry_engine.get_60s_chart_histories()

    def get_telemetry_vitals_snapshot(self):
        return self.telemetry_engine.get_telemetry_vitals_snapshot()

    async def vitals_sampler_loop(self, interval=1.0):
        await self.telemetry_engine.vitals_sampler_loop(interval=interval)

    def _queue_log(self, client_ip, domain, qtype, action, category, blocklist="-"):
        self.telemetry_engine.record_query(
            client_ip, domain, qtype, action, category, blocklist=blocklist,
            normalized_client_ip=True,
        )

    # ---- DNS Settings Persistence (shield.db) ----
    @staticmethod
    def _ensure_dns_settings_table(conn):
        conn.execute("""
            CREATE TABLE IF NOT EXISTS dns_settings (
                key TEXT PRIMARY KEY,
                value TEXT
            )
        """)
        cols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(dns_settings)").fetchall()}
        if "key" not in cols:
            conn.execute("ALTER TABLE dns_settings ADD COLUMN key TEXT")
        if "value" not in cols:
            conn.execute("ALTER TABLE dns_settings ADD COLUMN value TEXT")

    def _load_dns_settings_from_shield_db(self, initial_upstream=None):
        loaded = {}
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    self._ensure_dns_settings_table(sconn)
                    rows = sconn.execute("SELECT key, value FROM dns_settings WHERE key IS NOT NULL").fetchall()
                    for r in rows:
                        loaded[r["key"]] = r["value"]
        except Exception as e:
            logger.error("Failed reading dns_settings from shield.db: %s", e)

        if not loaded:
            legacy_up = None
            try:
                with closing(self._get_conn()) as conn:
                    conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
                    mrows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                    legacy_up = (mrows.get("upstream") or "").strip()
            except Exception:
                pass

            gw_ip = getattr(self.client_manager, "gateway_ip", None) or ""
            merged = dict(DEFAULT_DNS_SETTINGS)
            if gw_ip and gw_ip not in ("0.0.0.0", "127.0.0.1"):
                merged["conditional_router_ip"] = gw_ip

            if legacy_up and legacy_up not in ("1.1.1.1", "1.1.1.1, 8.8.8.8"):
                merged["custom_upstreams"] = legacy_up
            elif initial_upstream and str(initial_upstream).strip() not in ("1.1.1.1", "1.1.1.1, 8.8.8.8"):
                merged["custom_upstreams"] = str(initial_upstream).strip()

            with self._settings_lock:
                self.dns_settings = merged
                self._compile_runtime_dns_settings_locked()
            self._persist_dns_settings_to_shield_db(merged)
            return

        merged = dict(DEFAULT_DNS_SETTINGS)
        for k, default_val in DEFAULT_DNS_SETTINGS.items():
            if k not in loaded or loaded[k] is None:
                continue
            raw_v = loaded[k]
            try:
                if isinstance(default_val, bool):
                    if isinstance(raw_v, str):
                        merged[k] = raw_v.strip().lower() in ("1", "true", "yes", "on")
                    else:
                        merged[k] = bool(raw_v)
                elif isinstance(default_val, int):
                    merged[k] = int(float(raw_v))
                elif isinstance(default_val, list):
                    parsed_l = json.loads(raw_v) if isinstance(raw_v, str) and raw_v.startswith("[") else [
                        x.strip() for x in str(raw_v).split(",") if x.strip()
                    ]
                    merged[k] = parsed_l if isinstance(parsed_l, list) else list(default_val)
                else:
                    merged[k] = str(raw_v).strip()
            except Exception:
                merged[k] = default_val

        with self._settings_lock:
            self.dns_settings = merged
            self._compile_runtime_dns_settings_locked()

    def _persist_dns_settings_to_shield_db(self, settings_dict):
        try:
            rows_to_write = []
            for k, v in settings_dict.items():
                if isinstance(v, (list, dict)):
                    val_str = json.dumps(v)
                elif isinstance(v, bool):
                    val_str = "1" if v else "0"
                else:
                    val_str = str(v)
                rows_to_write.append((k, val_str))

            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    self._ensure_dns_settings_table(sconn)
                    sconn.executemany(
                        "INSERT OR REPLACE INTO dns_settings (key, value) VALUES (?, ?)",
                        rows_to_write
                    )
        except Exception as e:
            logger.error("Failed persisting dns_settings to shield.db: %s", e)

    def _schedule_background_geo_verification(self):
        with self.policy_engine.geo_lock:
            if self.policy_engine.geo_verify_in_progress:
                return
            self.policy_engine.geo_verify_in_progress = True

        def _worker():
            try:
                self.verify_upstreams_now(probe_latency=False)
            except Exception as e:
                logger.debug("Background GeoIP verification skipped: %s", e)
            finally:
                with self.policy_engine.geo_lock:
                    self.policy_engine.geo_verify_in_progress = False

        threading.Thread(target=_worker, daemon=True).start()

    def verify_upstreams_now(self, probe_latency=True):
        with self._settings_lock:
            cfg = dict(self.dns_settings)
            raw_custom = str(cfg.get("custom_upstreams") or "")
            custom_doh = str(cfg.get("custom_doh_url") or "").strip()
            presets = list(cfg.get("upstream_presets") or ["cloudflare", "google"])

        hosts_to_check = set()
        for tok in raw_custom.replace("\n", ",").split(","):
            t = parse_upstream_target(tok.strip(), listen_port=self.listen_port, server_ip=self.server_ip)
            if t and t.get("host"):
                hosts_to_check.add(t["host"])
        if custom_doh:
            t_doh = parse_upstream_target(custom_doh, listen_port=self.listen_port, server_ip=self.server_ip)
            if t_doh and t_doh.get("host"):
                hosts_to_check.add(t_doh["host"])
        for pid in presets:
            p_info = UPSTREAM_PRESETS.get(str(pid).strip().lower())
            if p_info:
                for s in p_info.get("servers", []):
                    hosts_to_check.add(s)
                if p_info.get("tls_hostname"):
                    hosts_to_check.add(p_info["tls_hostname"])

        new_entries = []
        for h in hosts_to_check:
            entry = self.policy_engine.verify_single_upstream_geo_sync(h, allow_network=True)
            if entry and entry.get("country_code") and entry.get("country_code") != "UNKNOWN":
                new_entries.append(entry)

        if new_entries:
            self.policy_engine.persist_geo_cache_entries_to_shield_db(new_entries)

        with self._settings_lock:
            self._compile_runtime_dns_settings_locked()
            targets_snapshot = list(self._upstream_targets)

        if probe_latency and targets_snapshot:
            self.upstream_client.probe_primary_upstream_sync(targets_snapshot[0])

        return self.get_security_status()

    def check_perimeter_source_ip(self, client_ip, domain="", proto="UDP", record_drop=True):
        bind_mode = str(self.dns_settings.get("bind_mode") or "lan_only").strip().lower()
        return self.policy_engine.check_perimeter_source_ip(
            client_ip=client_ip,
            bind_mode=bind_mode,
            domain=domain,
            proto=proto,
            record_drop=record_drop,
            log_callback=self._queue_log,
        )

    def get_security_status(self):
        with self._settings_lock:
            cfg = dict(self.dns_settings)
            active_ups = list(self._upstream_servers)
        with self.policy_engine.perimeter_lock:
            drops_total = int(self.policy_engine.perimeter_drops_total)
            recent_drops = list(self.policy_engine.recent_perimeter_drops)[:15]
            active_cidrs = [str(n) for n in self.policy_engine.compiled_perimeter_networks]
        with self.policy_engine.geo_lock:
            geo_status = list(self.policy_engine.upstream_geo_status)
            geo_blocked = list(self.policy_engine.geo_blocked_upstreams)

        proto = str(cfg.get("upstream_protocol") or "udp").lower()
        tls_stat = self.upstream_client.get_tls_status_snapshot(
            proto_mode=proto,
            active_upstreams=active_ups,
            fallback_latency_ms=self._last_upstream_latency_ms,
        )

        return {
            "bind_mode": cfg.get("bind_mode", "lan_only"),
            "custom_subnet_cidrs": cfg.get("custom_subnet_cidrs", ""),
            "active_perimeter_cidrs": active_cidrs,
            "perimeter_drops_total": drops_total,
            "recent_perimeter_drops": recent_drops,
            "geo_lock_enabled": bool(cfg.get("geo_lock_enabled", False)),
            "allowed_country_code": str(cfg.get("allowed_country_code") or "US").upper(),
            "allowed_country_name": COUNTRY_NAME_BY_CODE.get(
                str(cfg.get("allowed_country_code") or "US").upper(),
                str(cfg.get("allowed_country_code") or "US").upper(),
            ),
            "geo_strict_mode": bool(cfg.get("geo_strict_mode", True)),
            "upstream_geo_status": geo_status,
            "geo_blocked_upstreams": geo_blocked,
            "upstream_protocol": proto,
            "custom_dot_sni": cfg.get("custom_dot_sni", ""),
            "custom_doh_url": cfg.get("custom_doh_url", ""),
            "active_upstreams": active_ups,
            "tls_status": tls_stat,
            "countries_catalog": COUNTRY_CATALOG,
            "presets_catalog": list(UPSTREAM_PRESETS.values()),
        }

    def _build_candidate_targets(self, cfg):
        """Return (targets, transport) for the upstreams in cfg, before any geofence filtering."""
        proto_mode = str(cfg.get("upstream_protocol") or "udp").strip().lower()
        if proto_mode not in ("udp", "dot", "doh"):
            proto_mode = "udp"
            cfg["upstream_protocol"] = "udp"

        custom_sni = str(cfg.get("custom_dot_sni") or "").strip()
        custom_doh_url = str(cfg.get("custom_doh_url") or "").strip()

        candidate_targets = []
        seen_labels = set()

        if proto_mode == "doh" and custom_doh_url:
            for d_tok in custom_doh_url.replace("\n", ",").split(","):
                d_s = d_tok.strip()
                if not d_s:
                    continue
                if not d_s.lower().startswith("https://"):
                    d_s = "https://" + d_s
                t_doh = parse_upstream_target(d_s, listen_port=self.listen_port, server_ip=self.server_ip)
                if t_doh and t_doh["label"] not in seen_labels:
                    seen_labels.add(t_doh["label"])
                    candidate_targets.append(t_doh)

        raw_custom = str(cfg.get("custom_upstreams") or "")
        for token in raw_custom.replace("\n", ",").split(","):
            tok = token.strip()
            if not tok:
                continue
            if proto_mode == "dot" and not tok.lower().startswith(("tls://", "https://", "udp://", "tcp://")):
                tok_in = f"tls://{tok}"
            else:
                tok_in = tok
            t = parse_upstream_target(
                tok_in,
                listen_port=self.listen_port,
                server_ip=self.server_ip,
                default_sni=custom_sni,
            )
            if t and t["label"] not in seen_labels:
                seen_labels.add(t["label"])
                candidate_targets.append(t)

        presets = cfg.get("upstream_presets")
        if not isinstance(presets, list):
            presets = ["cloudflare", "google"]

        for pid in presets:
            p_info = UPSTREAM_PRESETS.get(str(pid).strip().lower())
            if not p_info:
                continue
            if proto_mode == "doh":
                doh_u = p_info.get("doh_url")
                if doh_u:
                    t = parse_upstream_target(doh_u, listen_port=self.listen_port, server_ip=self.server_ip)
                    if t and t["label"] not in seen_labels:
                        seen_labels.add(t["label"])
                        candidate_targets.append(t)
            elif proto_mode == "dot":
                p_sni = p_info.get("tls_hostname") or ""
                for srv in p_info.get("dot_servers") or [f"tls://{s}" for s in p_info["servers"]]:
                    t = parse_upstream_target(
                        srv,
                        listen_port=self.listen_port,
                        server_ip=self.server_ip,
                        default_sni=p_sni,
                    )
                    if t and t["label"] not in seen_labels:
                        seen_labels.add(t["label"])
                        candidate_targets.append(t)
            else:
                for srv in p_info["servers"]:
                    t = parse_upstream_target(srv, listen_port=self.listen_port, server_ip=self.server_ip)
                    if t and t["label"] not in seen_labels:
                        seen_labels.add(t["label"])
                        candidate_targets.append(t)

        if not candidate_targets:
            for fb in ("1.1.1.1", "8.8.8.8"):
                fb_tok = f"tls://{fb}" if proto_mode == "dot" else ("https://cloudflare-dns.com/dns-query" if proto_mode == "doh" else fb)
                t = parse_upstream_target(fb_tok, listen_port=self.listen_port, server_ip=self.server_ip)
                if t and t["label"] not in seen_labels:
                    seen_labels.add(t["label"])
                    candidate_targets.append(t)

        return candidate_targets, proto_mode

    def _geofence_rejection(self, cfg):
        """
        Return why cfg must not be saved, or None. With the geofence on, settings that
        leave no allowed upstream would stop DNS forwarding. The United States is
        exempt because it has a built-in fallback resolver.
        """
        if not cfg.get("geo_lock_enabled"):
            return None
        allowed_cc = str(cfg.get("allowed_country_code") or "US").strip().upper()
        if len(allowed_cc) != 2 or allowed_cc == "US":
            return None
        strict = bool(cfg.get("geo_strict_mode", True))
        targets, _ = self._build_candidate_targets(dict(cfg))

        def evaluate():
            return [
                self.policy_engine.evaluate_target_geo(
                    t, geo_lock_enabled=True, allowed_cc=allowed_cc, strict_mode=strict
                )
                for t in targets
            ]

        results = evaluate()
        if any(r["allowed"] for r in results):
            return None

        # A new custom upstream may not have been located yet, so look it up before rejecting.
        found = []
        for host in {r["host"] for r in results if r["country_code"] == "UNKNOWN"}:
            entry = self.policy_engine.verify_single_upstream_geo_sync(host, allow_network=True)
            if entry and entry.get("country_code") not in (None, "", "UNKNOWN"):
                found.append(entry)
        if found:
            self.policy_engine.persist_geo_cache_entries_to_shield_db(found)
            if any(r["allowed"] for r in evaluate()):
                return None

        name = COUNTRY_NAME_BY_CODE.get(allowed_cc, allowed_cc)
        return (
            f"Settings not saved: no upstream is allowed by the geofence for {name} ({allowed_cc}), "
            "so DNS forwarding would stop. Add an upstream verified in that country, "
            "choose another country, or turn off the geofence."
        )

    def _compile_runtime_dns_settings_locked(self):
        cfg = self.dns_settings

        bind_mode = self.policy_engine.update_perimeter_networks(
            cfg.get("bind_mode"),
            cfg.get("custom_subnet_cidrs"),
        )
        cfg["bind_mode"] = bind_mode

        boot_ips = []
        for part in str(cfg.get("bootstrap_dns") or "1.1.1.1, 9.9.9.9").replace("\n", ",").split(","):
            t = parse_upstream_target(part.strip(), listen_port=self.listen_port, server_ip=self.server_ip)
            if t and t["proto"] == "udp" and t["host"] not in boot_ips:
                boot_ips.append(t["host"])
        self._bootstrap_ips = boot_ips or ["1.1.1.1", "9.9.9.9"]

        candidate_targets, proto_mode = self._build_candidate_targets(cfg)

        geo_lock_en = bool(cfg.get("geo_lock_enabled", False))
        allowed_cc = str(cfg.get("allowed_country_code") or "US").strip().upper()
        if len(allowed_cc) != 2:
            allowed_cc = "US"
            cfg["allowed_country_code"] = "US"
        strict_geo = bool(cfg.get("geo_strict_mode", True))

        geo_status_list = []
        geo_blocked_list = []
        approved_targets = []

        for t in candidate_targets:
            g_eval = self.policy_engine.evaluate_target_geo(
                t,
                geo_lock_enabled=geo_lock_en,
                allowed_cc=allowed_cc,
                strict_mode=strict_geo,
            )
            geo_status_list.append(g_eval)
            if g_eval["allowed"]:
                approved_targets.append(t)
            else:
                geo_blocked_list.append(g_eval)
                self._emit_siem_event(
                    event_type="geo_violation",
                    severity="HIGH",
                    client_ip=g_eval.get("host") or "",
                    domain=g_eval.get("label") or "",
                    details={
                        "upstream_country": g_eval.get("country_code"),
                        "allowed_country": allowed_cc,
                        "org": g_eval.get("org") or "",
                        "reason": g_eval.get("status_reason") or "",
                    },
                    cooldown_sec=60.0,
                )

        if geo_lock_en and not approved_targets:
            if allowed_cc == "US":
                fb_tok = "tls://1.1.1.1" if proto_mode == "dot" else ("https://cloudflare-dns.com/dns-query" if proto_mode == "doh" else "1.1.1.1")
                fb_t = parse_upstream_target(fb_tok, listen_port=self.listen_port, server_ip=self.server_ip)
                if fb_t:
                    approved_targets.append(fb_t)
                    fb_eval = self.policy_engine.evaluate_target_geo(fb_t, geo_lock_enabled=True, allowed_cc="US", strict_mode=True)
                    fb_eval["status_reason"] = "Domestic US Fallback Activated (Configured upstream blocked by Geofence)"
                    geo_status_list.append(fb_eval)

        with self.policy_engine.geo_lock:
            self.policy_engine.upstream_geo_status = geo_status_list
            self.policy_engine.geo_blocked_upstreams = geo_blocked_list

        self._upstream_targets = approved_targets if (geo_lock_en or approved_targets) else candidate_targets
        self._upstream_servers = [t["label"] for t in self._upstream_targets]
        if geo_lock_en and not self._upstream_targets:
            logger.warning(
                "The upstream geofence (%s) allows no configured upstream. Queries that need one will get SERVFAIL.",
                allowed_cc,
            )

        cond_en = bool(cfg.get("conditional_enabled", False))
        router_raw = str(cfg.get("conditional_router_ip") or "").strip()
        cond_target = parse_upstream_target(router_raw, listen_port=self.listen_port, server_ip=self.server_ip) if (cond_en and router_raw) else None
        self._conditional_target = cond_target if (cond_target and cond_target["proto"] == "udp") else None

        nets = []
        if cond_en:
            raw_cidrs = str(cfg.get("conditional_cidr") or "192.168.0.0/16").replace("\n", ",")
            for cpart in raw_cidrs.split(","):
                cs = cpart.strip()
                if not cs:
                    continue
                try:
                    nets.append(ipaddress.ip_network(cs, strict=False))
                except ValueError:
                    pass
        self._conditional_networks = nets

        if self._conditional_target and self.client_manager is not None:
            self.client_manager.gateway_ip = self._conditional_target["host"]

        max_entries = max(100, int(cfg.get("cache_max_entries") or 10000))
        with self._dns_cache_lock:
            while len(self._dns_wire_cache) > max_entries:
                self._dns_wire_cache.popitem(last=False)

    def get_dns_settings(self):
        with self._settings_lock:
            cfg = dict(self.dns_settings)
            cfg["active_upstreams"] = list(self._upstream_servers)
            cfg["upstream"] = ", ".join(self._upstream_servers)
            cfg["upstream_dns"] = ", ".join(self._upstream_servers)
            cfg["presets_catalog"] = list(UPSTREAM_PRESETS.values())
            cfg["countries_catalog"] = COUNTRY_CATALOG
            cfg["cache_stats"] = self.get_cache_stats()
        cfg["security"] = self.get_security_status()
        return cfg

    def save_dns_settings(self, payload):
        if not isinstance(payload, dict):
            return False, "Invalid settings payload"

        need_geo_verify = False
        cache_settings_changed = False
        with self._settings_lock:
            nxt = dict(self.dns_settings)

            if "upstream_presets" in payload and isinstance(payload["upstream_presets"], list):
                nxt["upstream_presets"] = [
                    str(x).strip().lower()
                    for x in payload["upstream_presets"]
                    if str(x).strip().lower() in UPSTREAM_PRESETS
                ]
                need_geo_verify = True

            if "upstream_protocol" in payload:
                u_proto = str(payload.get("upstream_protocol") or "udp").strip().lower()
                if u_proto not in ("udp", "dot", "doh"):
                    return False, f"Invalid upstream_protocol '{u_proto}' (expected 'udp', 'dot', or 'doh')"
                nxt["upstream_protocol"] = u_proto
                need_geo_verify = True

            if "custom_dot_sni" in payload:
                nxt["custom_dot_sni"] = str(payload.get("custom_dot_sni") or "").strip().lower()

            if "custom_doh_url" in payload:
                raw_doh = str(payload.get("custom_doh_url") or "").strip()
                if raw_doh:
                    valid_dohs = []
                    for d_tok in raw_doh.replace("\n", ",").split(","):
                        ds = d_tok.strip()
                        if not ds:
                            continue
                        if not ds.lower().startswith("https://"):
                            ds = "https://" + ds
                        p_doh = parse_upstream_target(ds, listen_port=self.listen_port, server_ip=self.server_ip)
                        if not p_doh or p_doh.get("proto") != "doh":
                            return False, f"Invalid DNS-over-HTTPS (DoH) endpoint URL: '{d_tok.strip()}'"
                        valid_dohs.append(p_doh["raw"])
                    nxt["custom_doh_url"] = ", ".join(valid_dohs)
                else:
                    nxt["custom_doh_url"] = ""
                need_geo_verify = True

            if "bind_mode" in payload:
                b_mode = str(payload.get("bind_mode") or "lan_only").strip().lower()
                if b_mode not in ("lan_only", "custom_subnets", "all_interfaces"):
                    return False, f"Invalid bind_mode '{b_mode}'"
                nxt["bind_mode"] = b_mode

            if "custom_subnet_cidrs" in payload:
                raw_sub = payload.get("custom_subnet_cidrs")
                if isinstance(raw_sub, list):
                    raw_sub = ", ".join(str(x).strip() for x in raw_sub if str(x).strip())
                else:
                    raw_sub = str(raw_sub or "").strip()
                valid_cidrs = []
                for c_tok in raw_sub.replace("\n", ",").split(","):
                    cs = c_tok.strip()
                    if not cs:
                        continue
                    try:
                        net_obj = ipaddress.ip_network(cs, strict=False)
                        valid_cidrs.append(str(net_obj))
                    except ValueError:
                        return False, f"Invalid Perimeter CIDR Subnet: '{cs}'"
                nxt["custom_subnet_cidrs"] = ", ".join(valid_cidrs) or DEFAULT_DNS_SETTINGS["custom_subnet_cidrs"]

            if "geo_lock_enabled" in payload:
                nxt["geo_lock_enabled"] = bool(payload.get("geo_lock_enabled"))
                need_geo_verify = True

            if "allowed_country_code" in payload:
                cc_val = str(payload.get("allowed_country_code") or "US").strip().upper()
                if len(cc_val) != 2 or not cc_val.isalpha():
                    return False, f"Invalid ISO Country Code: '{cc_val}'"
                nxt["allowed_country_code"] = cc_val
                need_geo_verify = True

            if "geo_strict_mode" in payload:
                nxt["geo_strict_mode"] = bool(payload.get("geo_strict_mode"))

            if "custom_upstreams" in payload:
                raw_c = payload["custom_upstreams"]
                if isinstance(raw_c, list):
                    raw_c = ", ".join(str(x).strip() for x in raw_c if str(x).strip())
                else:
                    raw_c = str(raw_c or "").strip()

                valid_tokens = []
                for tok in raw_c.replace("\n", ",").split(","):
                    tok = tok.strip()
                    if not tok:
                        continue
                    parsed = parse_upstream_target(
                        tok,
                        listen_port=self.listen_port,
                        server_ip=self.server_ip,
                        default_sni=nxt.get("custom_dot_sni", ""),
                    )
                    if not parsed:
                        return False, f"Invalid or self-looping upstream target: '{tok}'"
                    valid_tokens.append(parsed["raw"])
                nxt["custom_upstreams"] = ", ".join(valid_tokens)
                need_geo_verify = True
            elif "upstream" in payload or "upstream_dns" in payload:
                up_raw = str(payload.get("upstream") or payload.get("upstream_dns") or "").strip()
                if up_raw:
                    valid_tokens = []
                    for tok in up_raw.replace("\n", ",").split(","):
                        tok = tok.strip()
                        if not tok:
                            continue
                        parsed = parse_upstream_target(
                            tok,
                            listen_port=self.listen_port,
                            server_ip=self.server_ip,
                            default_sni=nxt.get("custom_dot_sni", ""),
                        )
                        if parsed:
                            valid_tokens.append(parsed["raw"])
                    if valid_tokens:
                        nxt["custom_upstreams"] = ", ".join(valid_tokens)
                        need_geo_verify = True

            if "bootstrap_dns" in payload:
                nxt["bootstrap_dns"] = str(payload["bootstrap_dns"] or "1.1.1.1, 9.9.9.9").strip()

            if "routing_strategy" in payload:
                strat = str(payload["routing_strategy"] or "failover").strip().lower()
                nxt["routing_strategy"] = "parallel" if strat == "parallel" else "failover"

            if "conditional_enabled" in payload:
                nxt["conditional_enabled"] = bool(payload["conditional_enabled"])

            if "conditional_router_ip" in payload:
                r_ip = str(payload["conditional_router_ip"] or "").strip()
                if r_ip:
                    parsed_r = parse_upstream_target(r_ip, listen_port=self.listen_port, server_ip=self.server_ip)
                    if not parsed_r or parsed_r["proto"] != "udp":
                        return False, f"Invalid Conditional Forwarding Router IP: '{r_ip}'"
                    nxt["conditional_router_ip"] = parsed_r["raw"]
                else:
                    nxt["conditional_router_ip"] = ""

            if "conditional_cidr" in payload:
                c_str = str(payload["conditional_cidr"] or "").strip()
                if c_str:
                    for part in c_str.replace("\n", ",").split(","):
                        p = part.strip()
                        if p:
                            try:
                                ipaddress.ip_network(p, strict=False)
                            except ValueError:
                                return False, f"Invalid Local CIDR Subnet: '{p}'"
                nxt["conditional_cidr"] = c_str or "192.168.0.0/16"

            if "conditional_domain" in payload:
                dom_s = str(payload["conditional_domain"] or "").strip().lower().strip(".")
                nxt["conditional_domain"] = dom_s

            if "cache_enabled" in payload:
                nxt["cache_enabled"] = bool(payload["cache_enabled"])
            if "cache_max_entries" in payload and payload["cache_max_entries"] is not None:
                nxt["cache_max_entries"] = max(100, min(500000, int(float(payload["cache_max_entries"]))))
            if "cache_min_ttl" in payload and payload["cache_min_ttl"] is not None:
                nxt["cache_min_ttl"] = max(0, min(86400, int(float(payload["cache_min_ttl"]))))
            if "cache_max_ttl" in payload and payload["cache_max_ttl"] is not None:
                nxt["cache_max_ttl"] = max(60, min(604800, int(float(payload["cache_max_ttl"]))))
            if nxt["cache_max_ttl"] < nxt["cache_min_ttl"]:
                nxt["cache_max_ttl"] = max(60, nxt["cache_min_ttl"])
            if "optimistic_cache" in payload:
                nxt["optimistic_cache"] = bool(payload["optimistic_cache"])

            if "blocking_mode" in payload:
                bm = str(payload["blocking_mode"] or "zero_ip").strip().lower()
                nxt["blocking_mode"] = "nxdomain" if bm == "nxdomain" else "zero_ip"

            if "dnssec_enabled" in payload:
                nxt["dnssec_enabled"] = bool(payload["dnssec_enabled"])

            if "rate_limit_qps" in payload and payload["rate_limit_qps"] is not None:
                nxt["rate_limit_qps"] = max(0, min(10000, int(float(payload["rate_limit_qps"]))))

            geofence_keys = (
                "geo_lock_enabled", "allowed_country_code", "geo_strict_mode",
                "upstream_protocol", "upstream_presets", "custom_upstreams", "custom_doh_url",
            )
            if any(nxt.get(key) != self.dns_settings.get(key) for key in geofence_keys):
                rejection = self._geofence_rejection(nxt)
                if rejection:
                    return False, rejection

            cache_keys = (
                "upstream_protocol", "upstream_presets", "custom_upstreams",
                "custom_dot_sni", "custom_doh_url", "routing_strategy",
                "conditional_enabled", "conditional_router_ip", "conditional_domain",
                "conditional_cidr", "dnssec_enabled", "cache_enabled",
                "cache_min_ttl", "cache_max_ttl", "cache_max_entries",
            )
            cache_settings_changed = any(
                nxt.get(key) != self.dns_settings.get(key) for key in cache_keys
            )
            self.dns_settings = nxt
            self._compile_runtime_dns_settings_locked()

        if cache_settings_changed:
            with self._dns_cache_lock:
                self._dns_cache_generation += 1
                self._dns_wire_cache.clear()
        self._persist_dns_settings_to_shield_db(nxt)
        if need_geo_verify:
            self._schedule_background_geo_verification()
        return True, self.get_dns_settings()

    def save_ai_blocklist_group_ids(self, raw_group_ids):
        """Validate and persist the whole AI Blocklist target scope."""
        if not isinstance(raw_group_ids, (list, tuple, set)):
            return False, "AI Blocklist target groups must be supplied as a list"
        try:
            valid_groups = self.client_manager.get_all_groups()
            valid_ids = {int(group["id"]) for group in valid_groups}
        except Exception:
            return False, "Could not validate available client groups"
        all_group_id = int(getattr(self.client_manager, "all_group_id", 1) or 1)
        normalized = set()
        for raw_gid in raw_group_ids:
            if isinstance(raw_gid, bool):
                return False, "Target group IDs must be valid group IDs"
            if isinstance(raw_gid, float) and not raw_gid.is_integer():
                return False, f"Invalid target group ID: {raw_gid!r}"
            if isinstance(raw_gid, str) and not raw_gid.strip().isdigit():
                return False, f"Invalid target group ID: {raw_gid!r}"
            try:
                gid = int(raw_gid)
            except (TypeError, ValueError):
                return False, f"Invalid target group ID: {raw_gid!r}"
            if gid < 1:
                return False, f"Invalid target group ID: {raw_gid!r}"
            if gid not in valid_ids:
                return False, f"Target group {gid} no longer exists. Refresh the page and try again."
            normalized.add(gid)
        if not normalized:
            normalized = {all_group_id}
        elif all_group_id in normalized:
            normalized = {all_group_id}
        normalized_list = sorted(normalized)
        try:
            with closing(self._get_shield_conn()) as conn, conn:
                self._ensure_dns_settings_table(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO dns_settings (key, value) VALUES (?, ?)",
                    ("ai_blocklist_group_ids", json.dumps(normalized_list)),
                )
        except Exception as exc:
            logger.error("Failed saving AI Blocklist target groups: %s", exc)
            return False, "Could not save AI Blocklist target groups to shield.db"
        with self._settings_lock:
            self.dns_settings["ai_blocklist_group_ids"] = normalized_list
        return True, normalized_list

    def get_ai_blocklist_group_ids(self):
        with self._settings_lock:
            group_ids = self.dns_settings.get("ai_blocklist_group_ids") or [1]
            return list(group_ids)

    # ---- In-Memory DNS Wire Cache & Per-Client QPS Rate Limiter ----
    def get_cache_stats(self):
        with self._dns_cache_lock:
            size = len(self._dns_wire_cache)
            hits = self._cache_hits
            misses = self._cache_misses
            opt_hits = self._optimistic_hits
            total = hits + misses
            hit_rate = round((hits / total) * 100.0, 1) if total > 0 else 0.0
            return {
                "size": size,
                "max_entries": int(self.dns_settings.get("cache_max_entries") or 10000),
                "hits": hits,
                "misses": misses,
                "optimistic_hits": opt_hits,
                "hit_rate": hit_rate,
            }

    def flush_dns_cache(self):
        with self._dns_cache_lock:
            cleared = len(self._dns_wire_cache)
            self._dns_cache_generation += 1
            self._dns_wire_cache.clear()
            self._cache_hits = 0
            self._cache_misses = 0
            self._optimistic_hits = 0
        logger.info("Flushed Bastion in-memory DNS cache (%d entries removed).", cleared)
        return self.get_cache_stats()

    def _check_client_rate_limit(self, client_ip, now=None):
        limit_qps = int(self.dns_settings.get("rate_limit_qps") or 0)
        if limit_qps <= 0 or not client_ip or client_ip in ("127.0.0.1", "::1"):
            return False
        now_sec = int(time.time() if now is None else now)
        with self._rate_limit_lock:
            entry = self._client_qps_counters.get(client_ip)
            if entry is None or entry[0] != now_sec:
                self._client_qps_counters[client_ip] = [now_sec, 1]
                if len(self._client_qps_counters) > 4096:
                    self._client_qps_counters = {
                        k: v for k, v in self._client_qps_counters.items() if v[0] >= now_sec - 2
                    }
                return False
            entry[1] += 1
            return entry[1] > limit_qps

    # ---- Runtime Protection & AI State Flags ----
    def update_runtime_flags(self, protection_enabled=None, disabled_until=None, ai_enabled=None):
        with self._state_lock:
            if protection_enabled is not None:
                self._protection_enabled = bool(protection_enabled)
                self._disabled_until = float(disabled_until) if (not self._protection_enabled and disabled_until) else None
            if ai_enabled is not None:
                self._ai_enabled = bool(ai_enabled)
            self._last_state_sync = time.time()

    def _sync_flags_from_db(self):
        try:
            now = time.time()
            with closing(self._get_conn()) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS system_state (
                        id INTEGER PRIMARY KEY CHECK (id = 1),
                        protection_enabled INTEGER NOT NULL DEFAULT 1,
                        disabled_until REAL DEFAULT NULL,
                        ai_enabled INTEGER NOT NULL DEFAULT 1
                    )
                """)
                conn.execute("""
                    INSERT OR IGNORE INTO system_state (id, protection_enabled, disabled_until, ai_enabled)
                    VALUES (1, 1, NULL, 1)
                """)
                row = conn.execute(
                    "SELECT protection_enabled, disabled_until, COALESCE(ai_enabled, 1) FROM system_state WHERE id = 1"
                ).fetchone()

                if row is not None:
                    p_flag, raw_until, a_flag = row[0], row[1], row[2]
                    prot_on = bool(p_flag)
                    until_ts = float(raw_until) if raw_until is not None else None
                    if not prot_on and until_ts is not None and now >= until_ts:
                        prot_on = True
                        until_ts = None
                        with conn:
                            conn.execute("UPDATE system_state SET protection_enabled = 1, disabled_until = NULL WHERE id = 1")
                    with self._state_lock:
                        self._protection_enabled = prot_on
                        self._disabled_until = until_ts
                        self._ai_enabled = bool(a_flag)
                        self._last_state_sync = now
        except Exception as e:
            logger.error("Failed syncing system flags from SQLite: %s", e)
        finally:
            with self._state_lock:
                self._state_sync_in_flight = False

    def _get_fast_flags(self, now=None):
        ts_now = time.time() if now is None else now
        sync_needed = False
        with self._state_lock:
            if not self._protection_enabled and self._disabled_until is not None and ts_now >= self._disabled_until:
                self._protection_enabled = True
                self._disabled_until = None
                logger.info("Protection pause timer expired; automatically re-enabled DNS protection.")
            prot = self._protection_enabled
            ai = self._ai_enabled
            stale = (ts_now - self._last_state_sync) > 2.0
            if stale and not self._state_sync_in_flight:
                self._state_sync_in_flight = True
                sync_needed = True

        if sync_needed:
            try:
                loop = asyncio.get_running_loop()
                loop.run_in_executor(None, self._sync_flags_from_db)
            except RuntimeError:
                self._sync_flags_from_db()
            except Exception:
                with self._state_lock:
                    self._state_sync_in_flight = False

        return prot, ai

    def is_ai_enabled(self):
        _, ai_enabled = self._get_fast_flags()
        return ai_enabled

    # ---- AI Verdict Cache ----
    def _purge_overbroad_cached_verdicts(self):
        try:
            with closing(self._get_conn()) as conn:
                conn.execute("""
                    CREATE TABLE IF NOT EXISTS verdicts (
                        domain TEXT PRIMARY KEY,
                        category TEXT,
                        confidence INTEGER,
                        reason TEXT,
                        updated_at REAL,
                        enabled INTEGER NOT NULL DEFAULT 1
                    )
                """)
                rows = conn.execute("SELECT domain FROM verdicts WHERE domain LIKE '*.%'").fetchall()
                to_delete = []
                for r in rows:
                    dom = r[0]
                    overbroad, _ = self.guards.is_overbroad_wildcard(dom, aggression=7)
                    if overbroad or self.guards.is_protected(dom):
                        to_delete.append((dom,))
                if to_delete:
                    with conn:
                        conn.executemany("DELETE FROM verdicts WHERE domain = ?", to_delete)
                    logger.info("Purged %d over-broad/protected cached wildcard rules from verdicts.", len(to_delete))
        except Exception as e:
            logger.debug("Verdict startup cleanup skipped: %s", e)

    def _refresh_verdict_cache(self):
        with self._verdict_cache_lock:
            load_generation = self._verdict_cache_generation
        try:
            with closing(self._get_conn()) as conn:
                rows = conn.execute(
                    "SELECT domain, category, confidence, reason, updated_at, COALESCE(enabled, 1) AS enabled "
                    "FROM verdicts"
                ).fetchall()
                new_map = {}
                blk_cnt = 0
                for r in rows:
                    dom = (r[0] or "").lower().strip().rstrip(".")
                    cat = (r[1] or "")
                    if dom:
                        new_map[dom] = {
                            "domain": dom,
                            "category": cat,
                            "confidence": r[2],
                            "reason": r[3],
                            "updated_at": r[4],
                            "enabled": bool(r[5]),
                        }
                        if cat.lower() not in ("legitimate", "safe", "allow", "benign"):
                            blk_cnt += 1
                with self._verdict_cache_lock:
                    if load_generation == self._verdict_cache_generation:
                        self._verdict_cache = new_map
                        self._blocking_verdict_count = blk_cnt
                        self._verdict_cache_ts = time.time()
                    else:
                        self._verdict_cache_ts = 0.0
        except Exception as e:
            logger.debug("Failed refreshing in-memory verdict cache: %s", e)
        finally:
            with self._verdict_cache_lock:
                self._verdict_refresh_inflight = False

    def invalidate_verdict_cache(self):
        with self._verdict_cache_lock:
            self._verdict_cache_generation += 1
            self._verdict_cache_ts = 0.0

    def _get_cached_verdict_fast(self, domain, now=None):
        ts_now = time.time() if now is None else now
        need_refresh = False
        with self._verdict_cache_lock:
            if (ts_now - self._verdict_cache_ts) > 30.0 and not self._verdict_refresh_inflight:
                self._verdict_cache_ts = ts_now
                self._verdict_refresh_inflight = True
                need_refresh = True
            vmap = self._verdict_cache

        if need_refresh:
            try:
                asyncio.get_running_loop().run_in_executor(None, self._refresh_verdict_cache)
            except RuntimeError:
                self._refresh_verdict_cache()
                with self._verdict_cache_lock:
                    vmap = self._verdict_cache
        if domain in vmap:
            return vmap[domain]

        parts = domain.split(".")
        for i in range(1, len(parts) - 1):
            wc = "*." + ".".join(parts[i:])
            if wc in vmap:
                return vmap[wc]
        return None

    # ---- Upstream Forwarding & Optimistic Wire Cache ----
    @staticmethod
    def _patch_wire_txid(cached_wire, query_wire):
        return UpstreamClient.patch_wire_txid(cached_wire, query_wire)

    @staticmethod
    def _dns_wire_ttl_offsets(wire):
        """Return (offset, ttl) pairs for non-OPT/non-TSIG resource records."""
        if not wire or len(wire) < 12:
            return None

        def skip_name(data, offset):
            while offset < len(data):
                length = data[offset]
                if length & 0xC0 == 0xC0:
                    if offset + 1 >= len(data):
                        raise ValueError("Truncated DNS compression pointer")
                    return offset + 2
                if length & 0xC0:
                    raise ValueError("Invalid DNS label length")
                offset += 1
                if length == 0:
                    return offset
                offset += length
                if offset > len(data):
                    raise ValueError("Truncated DNS label")
            raise ValueError("Truncated DNS name")

        try:
            qdcount = int.from_bytes(wire[4:6], "big")
            counts = [int.from_bytes(wire[6:8], "big"),
                      int.from_bytes(wire[8:10], "big"),
                      int.from_bytes(wire[10:12], "big")]
            offset = 12
            for _ in range(qdcount):
                offset = skip_name(wire, offset)
                offset += 4
                if offset > len(wire):
                    raise ValueError("Truncated DNS question")

            ttl_offsets = []
            for record_count in counts:
                for _ in range(record_count):
                    offset = skip_name(wire, offset)
                    if offset + 10 > len(wire):
                        raise ValueError("Truncated DNS resource record")
                    rrtype = int.from_bytes(wire[offset:offset + 2], "big")
                    ttl_offset = offset + 4
                    ttl = int.from_bytes(wire[ttl_offset:ttl_offset + 4], "big")
                    rdlength = int.from_bytes(wire[offset + 8:offset + 10], "big")
                    offset += 10 + rdlength
                    if offset > len(wire):
                        raise ValueError("Truncated DNS rdata")
                    if rrtype == 250:  # Signed responses cannot be safely replayed from cache.
                        return None
                    if rrtype != 41:  # OPT's TTL field contains EDNS flags, not a TTL.
                        ttl_offsets.append((ttl_offset, ttl))
            return tuple(ttl_offsets)
        except (IndexError, ValueError):
            return None

    @classmethod
    def _render_cached_dns_wire(cls, entry, query_wire, now):
        """Patch transaction ID and age cached RR TTLs without reparsing DNS."""
        wire = bytearray(entry["wire"])
        if query_wire and len(query_wire) >= 2 and len(wire) >= 2:
            wire[0:2] = query_wire[0:2]
        age = max(0, int(now - entry["stored_at"]))
        for offset, ttl in entry["ttl_offsets"]:
            remaining = max(0, ttl - age)
            wire[offset:offset + 4] = remaining.to_bytes(4, "big")
        return bytes(wire)

    def _store_in_dns_cache(self, cache_key, resp_wire):
        if not self.dns_settings.get("cache_enabled") or not resp_wire or len(resp_wire) < 12:
            return
        try:
            if cache_key[-1] != self._dns_cache_generation:
                return
            rcode = resp_wire[3] & 0x0F
            if rcode not in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
                return

            min_ttl = max(0, int(self.dns_settings.get("cache_min_ttl", 0)))
            max_ttl = max(min_ttl, int(self.dns_settings.get("cache_max_ttl", 86400)))
            max_entries = max(100, int(self.dns_settings.get("cache_max_entries") or 10000))

            msg = dns.message.from_wire(resp_wire)
            if msg.flags & dns.flags.TC:
                return
            ttl_offsets = self._dns_wire_ttl_offsets(resp_wire)
            if ttl_offsets is None:
                return

            rcode = msg.rcode()
            is_negative = rcode == dns.rcode.NXDOMAIN or (
                rcode == dns.rcode.NOERROR and not msg.answer
            )
            if is_negative:
                soa_rrsets = [rr for rr in msg.authority if rr.rdtype == dns.rdatatype.SOA]
                if not soa_rrsets:
                    return
                ttl = min(
                    min(int(rr.ttl), int(rdata.minimum))
                    for rr in soa_rrsets
                    for rdata in rr
                )
            else:
                ttl_values = [int(rr.ttl) for rr in (msg.answer + msg.authority) if rr.ttl >= 0]
                ttl = min(ttl_values) if ttl_values else min_ttl

            clamped_ttl = max(min_ttl, min(max_ttl, int(ttl)))
            now = time.time()

            # TTL clamping is an explicit Bastion setting. Apply it once while
            # caching, then subtract residence time on every cache hit.
            cached_ttls = tuple(
                (offset, max(min_ttl, min(max_ttl, int(rr_ttl))))
                for offset, rr_ttl in ttl_offsets
            )

            with self._dns_cache_lock:
                self._dns_wire_cache[cache_key] = {
                    "wire": resp_wire,
                    "ttl_offsets": cached_ttls,
                    "stored_at": now,
                    "expires_at": now + clamped_ttl,
                    "refreshing": False,
                }
                self._dns_wire_cache.move_to_end(cache_key)
                while len(self._dns_wire_cache) > max_entries:
                    self._dns_wire_cache.popitem(last=False)
        except Exception:
            pass

    async def _background_optimistic_refresh(self, cache_key, raw_wire, query_msg, is_tcp=False):
        try:
            fresh_wire = await self._forward_upstream_network(raw_wire, query_msg=query_msg, is_tcp=is_tcp)
            if fresh_wire and len(fresh_wire) >= 12:
                self._store_in_dns_cache(cache_key, fresh_wire)
        except Exception:
            pass
        finally:
            with self._dns_cache_lock:
                entry = self._dns_wire_cache.get(cache_key)
                if entry:
                    entry["refreshing"] = False

    async def _forward_upstream_network(self, raw_wire, query_msg=None, is_tcp=False):
        return await self.upstream_client.forward_upstream_network(
            raw_wire=raw_wire,
            query_msg=query_msg,
            is_tcp=is_tcp,
            upstream_targets=self._upstream_targets,
            routing_strategy=self.dns_settings.get("routing_strategy", "failover"),
            dnssec_enabled=bool(self.dns_settings.get("dnssec_enabled", False)),
            conditional_enabled=bool(self.dns_settings.get("conditional_enabled", False)),
            conditional_target=self._conditional_target,
            conditional_domain=self.dns_settings.get("conditional_domain", "lan"),
            conditional_networks=self._conditional_networks,
            custom_dot_sni=self.dns_settings.get("custom_dot_sni", ""),
            bootstrap_ips=self._bootstrap_ips,
        )

    async def forward_raw_upstream(self, raw_wire, query_msg=None, is_tcp=False):
        cache_on = bool(self.dns_settings.get("cache_enabled", True))
        cache_key = None

        if (cache_on and query_msg is not None and query_msg.question
                and query_msg.opcode() == dns.opcode.QUERY):
            q0 = query_msg.question[0]
            # EDNS options such as ECS can make answers client-specific. Keep
            # such queries out of the shared cache instead of risking reuse.
            if int(q0.rdclass) == dns.rdataclass.IN and not query_msg.options:
                qdom = q0.name.to_text().rstrip(".").lower()
                dnssec_flag = bool(self.dns_settings.get("dnssec_enabled", False))
                query_flag_mask = dns.flags.RD | dns.flags.CD | dns.flags.AD
                cache_key = (
                    qdom,
                    int(q0.rdtype),
                    int(q0.rdclass),
                    int(query_msg.flags & query_flag_mask),
                    int(query_msg.edns),
                    int(query_msg.ednsflags) if query_msg.edns >= 0 else 0,
                    int(query_msg.payload) if query_msg.edns >= 0 else 0,
                    dnssec_flag,
                    self._dns_cache_generation,
                )
            now = time.time()

        if cache_key is not None:
            with self._dns_cache_lock:
                entry = self._dns_wire_cache.get(cache_key)
                if entry is not None:
                    if now < entry["expires_at"]:
                        self._cache_hits += 1
                        self._dns_wire_cache.move_to_end(cache_key)
                        return self._render_cached_dns_wire(entry, raw_wire, now)
                    elif self.dns_settings.get("optimistic_cache", False):
                        self._cache_hits += 1
                        self._optimistic_hits += 1
                        if not entry.get("refreshing"):
                            entry["refreshing"] = True
                            asyncio.create_task(
                                self._background_optimistic_refresh(cache_key, raw_wire, query_msg, is_tcp=is_tcp)
                            )
                        return self._render_cached_dns_wire(entry, raw_wire, now)
                    else:
                        self._dns_wire_cache.pop(cache_key, None)

                self._cache_misses += 1

        resp_wire = await self._forward_upstream_network(raw_wire, query_msg=query_msg, is_tcp=is_tcp)
        if cache_key is not None and resp_wire:
            self._store_in_dns_cache(cache_key, resp_wire)
        return resp_wire

    # ---- Port 53 Hot-Path Query Resolution ----
    async def resolve_wire_query(self, raw_wire, query_msg, client_ip, is_tcp=False, perimeter_checked=False):
        if not query_msg.question:
            return None, "invalid", None

        now = time.time()
        norm_ip = normalize_ip(client_ip)
        question = query_msg.question[0]
        domain = question.name.to_text().rstrip(".").lower()
        qtype = dns.rdatatype.to_text(question.rdtype)

        # 00. INBOUND PERIMETER GATE: O(1) source-IP subnet check
        if not perimeter_checked and not self.check_perimeter_source_ip(
            norm_ip, domain=domain, proto="TCP" if is_tcp else "UDP", record_drop=True
        ):
            return None, "perimeter_drop", "Perimeter Drop"

        # Emergency mode overrides normal protection pauses, client bypasses, and policies.
        # Local management names, private reverse lookups, and loopback DNS remain usable.
        if (self.policy_engine.is_emergency_lock_active()
                and not self._is_emergency_management_query(norm_ip, domain, question.rdtype)):
            blocked = self.create_sinkhole_response(query_msg).to_wire()
            self._queue_log(norm_ip, domain, qtype, "block_static", "Emergency DNS Lock", "Emergency DNS Lock")
            return blocked, "block_static", "Emergency DNS Lock"

        # 0. FAST-PATH BYPASS: Global protection pause flag
        prot_enabled, ai_enabled = self._get_fast_flags(now=now)
        if not prot_enabled:
            if self.client_manager is not None:
                try:
                    self.client_manager.touch_client(norm_ip, normalized=True)
                except Exception:
                    pass
            resp_wire = await self.forward_raw_upstream(raw_wire, query_msg=query_msg, is_tcp=is_tcp)
            self._queue_log(norm_ip, domain, qtype, "allow", "Protection Paused", "-")
            return resp_wire, "allow", "Protection Paused"

        # 0b. Per-Client QPS Rate Limiter
        if self._check_client_rate_limit(norm_ip, now=now):
            refused = dns.message.make_response(query_msg)
            refused.set_rcode(dns.rcode.REFUSED)
            return refused.to_wire(), "rate_limited", "Rate Limited"

        # Resolve client group memberships in RAM (single lock acquisition)
        active_group_ids = {1}
        group_names_by_id = {1: "All"}
        if self.client_manager is not None:
            try:
                touch_and_resolve = getattr(
                    self.client_manager, "touch_client_and_get_group_context_for_ip", None
                )
                if callable(touch_and_resolve):
                    active_group_ids, group_names_by_id = touch_and_resolve(
                        norm_ip, normalized=True
                    )
                else:
                    self.client_manager.touch_client(norm_ip, normalized=True)
                    active_group_ids, group_names_by_id = self.client_manager.get_client_group_context_for_ip(norm_ip)
            except Exception as e:
                logger.debug("Group lookup error for %s: %s", norm_ip, e)

        # Evaluate security & filtering policies in PolicyEngine
        decision, action, category, blocklist_label = self.policy_engine.evaluate_query_policy(
            norm_ip=norm_ip,
            domain=domain,
            qtype=qtype,
            active_group_ids=active_group_ids,
            group_names_by_id=group_names_by_id,
            ai_enabled=ai_enabled,
            get_cached_verdict_fn=self._get_cached_verdict_fast,
            ai_blocklist_group_ids=self.get_ai_blocklist_group_ids(),
        )

        self._queue_log(norm_ip, domain, qtype, action, category, blocklist_label)
        if decision == "sinkhole":
            return self.create_sinkhole_response(query_msg).to_wire(), action, category
        if decision == "refuse":
            refused = dns.message.make_response(query_msg)
            refused.set_rcode(dns.rcode.REFUSED)
            return refused.to_wire(), action, category

        resp_wire = await self.forward_raw_upstream(raw_wire, query_msg=query_msg, is_tcp=is_tcp)
        return resp_wire, action, category

    def _is_emergency_management_query(self, client_ip, domain, rdtype):
        try:
            if ipaddress.ip_address(normalize_ip(client_ip)).is_loopback:
                return True
        except ValueError:
            pass

        normalized_domain = str(domain or "").strip().lower().rstrip(".")
        if rdtype == dns.rdatatype.PTR or normalized_domain.endswith((".in-addr.arpa", ".ip6.arpa")):
            try:
                reverse_ip = dns.reversename.to_address(dns.name.from_text(normalized_domain))
                return ipaddress.ip_address(reverse_ip).is_private or ipaddress.ip_address(reverse_ip).is_loopback
            except Exception:
                return False

        conditional_enabled = bool(self.dns_settings.get("conditional_enabled")) and bool(self._conditional_target)
        if not conditional_enabled:
            return False

        conditional_domain = str(self.dns_settings.get("conditional_domain") or "").strip().lower().strip(".")
        if conditional_domain and (normalized_domain == conditional_domain or
                                   normalized_domain.endswith("." + conditional_domain)):
            return True
        return False

    async def resolve_query(self, query_msg, client_ip):
        raw_wire = query_msg.to_wire()
        resp_wire, action, category = await self.resolve_wire_query(raw_wire, query_msg, client_ip, is_tcp=False)
        if resp_wire:
            return dns.message.from_wire(resp_wire), action, category
        return None, action, category

    def create_sinkhole_response(self, query_msg):
        response = dns.message.make_response(query_msg)
        response.flags |= dns.flags.AA

        if self.dns_settings.get("blocking_mode") == "nxdomain":
            response.set_rcode(dns.rcode.NXDOMAIN)
            return response

        for question in query_msg.question:
            if question.rdtype == dns.rdatatype.AAAA:
                rrset = dns.rrset.from_text(question.name, 60, "IN", "AAAA", "::")
                response.answer.append(rrset)
            elif question.rdtype == dns.rdatatype.A:
                rrset = dns.rrset.from_text(question.name, 60, "IN", "A", "0.0.0.0")
                response.answer.append(rrset)

        return response
