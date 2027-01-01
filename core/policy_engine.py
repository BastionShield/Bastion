import ipaddress
import json
import logging
import os
import re
import socket
import sqlite3
import threading
import time
import urllib.parse
import urllib.request
from datetime import datetime
from collections import deque
from contextlib import closing
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

try:
    import maxminddb
except ImportError:
    maxminddb = None

from core.blocklists import (
    ensure_temporary_bypasses_schema,
    ensure_timed_service_policies_schema,
    ensure_upstream_geo_cache_schema,
)
from core.clients import normalize_ip, canonical_client_key, SERVICES_BY_ID

logger = logging.getLogger("BastionPolicy")

_DURATION_RE = re.compile(r"^\s*(\d+(?:\.\d+)?)\s*([smhd]?)\s*$", re.I)


def parse_override_duration_seconds(raw_duration):
    """
    Parses override duration:
      - Returns `None` for Indefinite ('indefinite', 'inf', 'forever', '0', 0, None when explicitly indefinite)
      - Returns positive integer seconds for '15m', '30m', '60m', '1h', or custom minutes/seconds.
    """
    if raw_duration is None:
        return None
    if isinstance(raw_duration, (int, float)):
        val = int(float(raw_duration))
        if val <= 0:
            return None
        return max(10, min(86400 * 30, val))

    s = str(raw_duration).strip().lower()
    if not s or s in ("0", "indefinite", "inf", "forever", "permanent", "null", "none"):
        return None

    m = _DURATION_RE.match(s)
    if not m:
        return 900
    val = float(m.group(1))
    if val <= 0:
        return None
    unit = (m.group(2) or "s").lower()
    mult = {"s": 1, "m": 60, "h": 3600, "d": 86400}.get(unit, 1)
    return max(10, min(86400 * 30, int(val * mult)))


UPSTREAM_PRESETS = {
    "cloudflare": {
        "id": "cloudflare",
        "name": "Cloudflare DNS",
        "servers": ["1.1.1.1", "1.0.0.1"],
        "dot_servers": ["tls://1.1.1.1", "tls://1.0.0.1"],
        "tls_hostname": "cloudflare-dns.com",
        "doh_url": "https://cloudflare-dns.com/dns-query",
        "country_code": "US",
        "country_name": "United States",
        "org": "Cloudflare, Inc.",
        "badge": "1.1.1.1 / 1.0.0.1 • Anycast Fast",
    },
    "quad9": {
        "id": "quad9",
        "name": "Quad9 Security",
        "servers": ["9.9.9.9", "149.112.112.112"],
        "dot_servers": ["tls://9.9.9.9", "tls://149.112.112.112"],
        "tls_hostname": "dns.quad9.net",
        "doh_url": "https://dns.quad9.net/dns-query",
        "country_code": "US",
        "country_name": "United States",
        "org": "Quad9 / PCH",
        "badge": "9.9.9.9 / 149.112.112.112 • Threat Block",
    },
    "google": {
        "id": "google",
        "name": "Google Public DNS",
        "servers": ["8.8.8.8", "8.8.4.4"],
        "dot_servers": ["tls://8.8.8.8", "tls://8.8.4.4"],
        "tls_hostname": "dns.google",
        "doh_url": "https://dns.google/dns-query",
        "country_code": "US",
        "country_name": "United States",
        "org": "Google LLC",
        "badge": "8.8.8.8 / 8.8.4.4 • Global Anycast",
    },
    "opendns": {
        "id": "opendns",
        "name": "Cisco OpenDNS",
        "servers": ["208.67.222.222", "208.67.220.220"],
        "dot_servers": ["tls://208.67.222.222", "tls://208.67.220.220"],
        "tls_hostname": "dns.opendns.com",
        "doh_url": "https://doh.opendns.com/dns-query",
        "country_code": "US",
        "country_name": "United States",
        "org": "Cisco OpenDNS",
        "badge": "208.67.222.222 / 208.67.220.220",
    },
}

KNOWN_DOT_SNI_BY_IP = {
    "1.1.1.1": "cloudflare-dns.com",
    "1.0.0.1": "cloudflare-dns.com",
    "2606:4700:4700::1111": "cloudflare-dns.com",
    "2606:4700:4700::1001": "cloudflare-dns.com",
    "cloudflare-dns.com": "cloudflare-dns.com",
    "one.one.one.one": "one.one.one.one",
    "9.9.9.9": "dns.quad9.net",
    "149.112.112.112": "dns.quad9.net",
    "2620:fe::fe": "dns.quad9.net",
    "dns.quad9.net": "dns.quad9.net",
    "8.8.8.8": "dns.google",
    "8.8.4.4": "dns.google",
    "2001:4860:4860::8888": "dns.google",
    "2001:4860:4860::8844": "dns.google",
    "dns.google": "dns.google",
    "208.67.222.222": "dns.opendns.com",
    "208.67.220.220": "dns.opendns.com",
    "dns.opendns.com": "dns.opendns.com",
    "doh.opendns.com": "doh.opendns.com",
    "94.140.14.14": "dns.adguard-dns.com",
    "94.140.15.15": "dns.adguard-dns.com",
    "dns.adguard-dns.com": "dns.adguard-dns.com",
}

VETTED_RESOLVER_GEO_REGISTRY = {
    "1.1.1.1": ("US", "United States", "Cloudflare, Inc."),
    "1.0.0.1": ("US", "United States", "Cloudflare, Inc."),
    "2606:4700:4700::1111": ("US", "United States", "Cloudflare, Inc."),
    "2606:4700:4700::1001": ("US", "United States", "Cloudflare, Inc."),
    "cloudflare-dns.com": ("US", "United States", "Cloudflare, Inc."),
    "one.one.one.one": ("US", "United States", "Cloudflare, Inc."),
    "9.9.9.9": ("US", "United States", "Quad9 / Packet Clearing House"),
    "149.112.112.112": ("US", "United States", "Quad9 / Packet Clearing House"),
    "2620:fe::fe": ("US", "United States", "Quad9 / Packet Clearing House"),
    "dns.quad9.net": ("US", "United States", "Quad9 / Packet Clearing House"),
    "8.8.8.8": ("US", "United States", "Google LLC"),
    "8.8.4.4": ("US", "United States", "Google LLC"),
    "2001:4860:4860::8888": ("US", "United States", "Google LLC"),
    "2001:4860:4860::8844": ("US", "United States", "Google LLC"),
    "dns.google": ("US", "United States", "Google LLC"),
    "208.67.222.222": ("US", "United States", "Cisco OpenDNS"),
    "208.67.220.220": ("US", "United States", "Cisco OpenDNS"),
    "dns.opendns.com": ("US", "United States", "Cisco OpenDNS"),
    "doh.opendns.com": ("US", "United States", "Cisco OpenDNS"),
    "4.2.2.1": ("US", "United States", "Level 3 / Lumen"),
    "4.2.2.2": ("US", "United States", "Level 3 / Lumen"),
    "45.90.28.0": ("US", "United States", "NextDNS, Inc."),
    "45.90.30.0": ("US", "United States", "NextDNS, Inc."),
    "dns.nextdns.io": ("US", "United States", "NextDNS, Inc."),
    "76.76.2.0": ("CA", "Canada", "Control D / Windscribe"),
    "76.76.10.0": ("CA", "Canada", "Control D / Windscribe"),
    "149.112.121.10": ("CA", "Canada", "CIRA Canadian Shield"),
    "149.112.122.10": ("CA", "Canada", "CIRA Canadian Shield"),
    "private.canadianshield.cira.ca": ("CA", "Canada", "CIRA Canadian Shield"),
    "84.200.69.80": ("DE", "Germany", "DNS.Watch"),
    "84.200.70.40": ("DE", "Germany", "DNS.Watch"),
    "194.242.2.2": ("SE", "Sweden", "Mullvad VPN AB"),
    "dns.mullvad.net": ("SE", "Sweden", "Mullvad VPN AB"),
    "94.140.14.14": ("CY", "Cyprus", "AdGuard Software Ltd"),
    "94.140.15.15": ("CY", "Cyprus", "AdGuard Software Ltd"),
    "dns.adguard-dns.com": ("CY", "Cyprus", "AdGuard Software Ltd"),
    "77.88.8.8": ("RU", "Russia", "Yandex.DNS"),
    "77.88.8.1": ("RU", "Russia", "Yandex.DNS"),
    "114.114.114.114": ("CN", "China", "114DNS Nanjing Xinfeng"),
    "223.5.5.5": ("CN", "China", "Alibaba AliDNS"),
    "223.6.6.6": ("CN", "China", "Alibaba AliDNS"),
    "180.76.76.76": ("CN", "China", "Baidu Public DNS"),
    "119.29.29.29": ("CN", "China", "Tencent DNSPod"),
    "168.126.63.1": ("KR", "South Korea", "KT Corp"),
    "101.101.101.101": ("TW", "Taiwan", "TWNIC Quad101"),
}

COUNTRY_CATALOG = [
    {"code": "US", "name": "United States (Default)"},
    {"code": "CA", "name": "Canada"},
    {"code": "GB", "name": "United Kingdom"},
    {"code": "DE", "name": "Germany"},
    {"code": "AU", "name": "Australia"},
    {"code": "JP", "name": "Japan"},
    {"code": "FR", "name": "France"},
    {"code": "NL", "name": "Netherlands"},
    {"code": "CH", "name": "Switzerland"},
    {"code": "SE", "name": "Sweden"},
    {"code": "NO", "name": "Norway"},
    {"code": "DK", "name": "Denmark"},
    {"code": "FI", "name": "Finland"},
    {"code": "IE", "name": "Ireland"},
    {"code": "IT", "name": "Italy"},
    {"code": "ES", "name": "Spain"},
    {"code": "PT", "name": "Portugal"},
    {"code": "AT", "name": "Austria"},
    {"code": "BE", "name": "Belgium"},
    {"code": "PL", "name": "Poland"},
    {"code": "CZ", "name": "Czechia"},
    {"code": "NZ", "name": "New Zealand"},
    {"code": "SG", "name": "Singapore"},
    {"code": "KR", "name": "South Korea"},
    {"code": "TW", "name": "Taiwan"},
    {"code": "IN", "name": "India"},
    {"code": "BR", "name": "Brazil"},
    {"code": "MX", "name": "Mexico"},
    {"code": "AR", "name": "Argentina"},
    {"code": "CL", "name": "Chile"},
    {"code": "ZA", "name": "South Africa"},
    {"code": "IL", "name": "Israel"},
    {"code": "AE", "name": "United Arab Emirates"},
]

COUNTRY_NAME_BY_CODE = {
    c["code"]: c["name"].replace(" (Default)", "")
    for c in COUNTRY_CATALOG
}
COUNTRY_NAME_BY_CODE.update({
    "CY": "Cyprus",
    "RU": "Russia",
    "CN": "China",
    "LOCAL": "Local Private LAN",
})

RFC1918_AND_LOCAL_NETWORKS = (
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("fc00::/7"),
)

DEFAULT_DNS_SETTINGS = {
    "upstream_presets": ["cloudflare", "google"],
    "custom_upstreams": "",
    "bootstrap_dns": "1.1.1.1, 9.9.9.9",
    "routing_strategy": "failover",
    "conditional_enabled": False,
    "conditional_router_ip": "",
    "conditional_cidr": "192.168.0.0/16",
    "conditional_domain": "lan",
    "cache_enabled": True,
    "cache_max_entries": 10000,
    "cache_min_ttl": 0,
    "cache_max_ttl": 86400,
    "optimistic_cache": False,
    "blocking_mode": "zero_ip",
    "dnssec_enabled": False,
    "rate_limit_qps": 0,
    "bind_mode": "lan_only",
    "custom_subnet_cidrs": "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, 127.0.0.0/8, ::1/128, fe80::/10, fc00::/7",
    "geo_lock_enabled": False,
    "allowed_country_code": "US",
    "geo_strict_mode": True,
    "ai_blocklist_group_ids": [1],
    "upstream_protocol": "udp",
    "custom_dot_sni": "",
    "custom_doh_url": "",
}


def parse_upstream_target(raw_str, listen_port=53, server_ip=None, default_sni=""):
    if not raw_str:
        return None
    s = str(raw_str).strip()
    if not s:
        return None

    lower = s.lower()
    if lower.startswith("https://"):
        parsed = urllib.parse.urlparse(s)
        if not parsed.netloc:
            return None
        host_only = (parsed.hostname or parsed.netloc).strip().lower()
        return {
            "raw": s,
            "proto": "doh",
            "host": host_only,
            "port": parsed.port or 443,
            "url": s,
            "sni": host_only,
            "label": s,
        }

    if lower.startswith("tls://"):
        rest = s[6:].strip().rstrip("/")
        explicit_sni = ""
        if "#" in rest:
            rest, explicit_sni = rest.split("#", 1)
            rest = rest.strip()
            explicit_sni = explicit_sni.strip()
        host = rest
        port = 853
        if ":" in rest and not rest.startswith("["):
            h_part, p_part = rest.rsplit(":", 1)
            try:
                port = int(p_part)
                host = h_part
            except ValueError:
                pass
        if not host:
            return None
        sni_host = explicit_sni or default_sni or KNOWN_DOT_SNI_BY_IP.get(host.lower(), host)
        raw_val = f"tls://{host}:{port}" if port != 853 else f"tls://{host}"
        if explicit_sni:
            raw_val = f"{raw_val}#{explicit_sni}"
        return {
            "raw": raw_val,
            "proto": "dot",
            "host": host,
            "port": port,
            "sni": sni_host,
            "label": f"tls://{host}:{port}",
        }

    if lower.startswith("udp://") or lower.startswith("tcp://"):
        s = s[6:].strip()

    host = s
    port = 53
    if s.startswith("[") and "]" in s:
        end_b = s.find("]")
        host = s[1:end_b]
        rem = s[end_b + 1:]
        if rem.startswith(":"):
            try:
                port = int(rem[1:])
            except ValueError:
                return None
    elif s.count(":") == 1:
        h_part, p_part = s.rsplit(":", 1)
        try:
            port = int(p_part)
            host = h_part.strip()
        except ValueError:
            return None

    if not (1 <= port <= 65535):
        return None

    try:
        ip_obj = ipaddress.ip_address(host)
        if ip_obj.is_unspecified or ip_obj.is_multicast:
            return None
        if (ip_obj.is_loopback or (server_ip and str(ip_obj) == server_ip)) and int(port) == int(listen_port):
            return None
        canonical_ip = str(ip_obj)
        label = f"{canonical_ip}:{port}" if port != 53 else canonical_ip
        return {
            "raw": label,
            "proto": "udp",
            "host": canonical_ip,
            "port": int(port),
            "sni": default_sni or KNOWN_DOT_SNI_BY_IP.get(canonical_ip, canonical_ip),
            "label": label,
        }
    except ValueError:
        return None


class PolicyEngine:
    """
    Encapsulates all Bastion DNS security & filtering policies:
      - Inbound Perimeter & Subnet CIDR Locking
      - Upstream Country Geofencing & GeoIP Verification
      - Unified Policy Overrides ('bypass' & 'block_all' + Group DNS Lock)
      - Multi-VLAN CIDR Policies, Shannon Entropy Tunneling Guard, Custom Rules,
        Blocked Services, Static Shield Blocklists, and Cached AI Verdicts.
    """
    def __init__(
        self,
        guards,
        blocklist_manager,
        client_manager=None,
        subnet_policy_engine=None,
        tunneling_detector=None,
        siem_exporter=None,
        cache_db_path="data/cache.db",
        shield_db_path="data/shield.db",
    ):
        self.guards = guards
        self.blocklist_manager = blocklist_manager
        self.client_manager = client_manager
        self.subnet_policy_engine = subnet_policy_engine
        self.tunneling_detector = tunneling_detector
        self.siem_exporter = siem_exporter
        self.cache_db_path = os.path.abspath(cache_db_path)
        self.shield_db_path = os.path.abspath(shield_db_path)

        # Inbound Perimeter Lock State
        self.perimeter_lock = threading.RLock()
        self.compiled_perimeter_networks = list(RFC1918_AND_LOCAL_NETWORKS)
        self.perimeter_ip_verdict_cache = {}
        self.perimeter_drops_total = 0
        self.recent_perimeter_drops = deque(maxlen=50)
        self.perimeter_drop_log_throttle = {}

        # Upstream Geofence State
        self.geo_lock = threading.RLock()
        self.upstream_geo_cache = {}
        self.upstream_geo_status = []
        self.geo_blocked_upstreams = []
        self.detected_host_country = "US"
        self.geo_verify_in_progress = False

        # Unified Policy Overrides ('bypass' & 'block_all')
        self.bypass_lock = threading.RLock()
        self.active_bypasses = []
        self.next_bypass_id = int(time.time() * 1000) % 100000000
        self.bypass_db_queue = deque()
        self.bypass_db_event = threading.Event()
        self.bypass_db_worker_started = False
        self._schedule_lock = threading.RLock()
        self._last_service_schedule_signature = None
        self._last_synced_service_rows_sig = None

        # Global Emergency DNS Lock; hot-path reads are in-memory only.
        self.emergency_lock_lock = threading.RLock()
        self.emergency_lock_active = False
        self.emergency_lock_triggered_at = None
        self.emergency_lock_expires_at = None
        self._load_emergency_lock_state()

    def _get_shield_conn(self):
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        conn = sqlite3.connect(self.shield_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _load_emergency_lock_state(self):
        now = time.time()
        try:
            with closing(self._get_shield_conn()) as conn:
                with conn:
                    conn.execute("""CREATE TABLE IF NOT EXISTS emergency_lock_state (
                        id INTEGER PRIMARY KEY CHECK(id=1),
                        active INTEGER NOT NULL DEFAULT 0,
                        triggered_at REAL,
                        expires_at REAL
                    )""")
                    conn.execute("INSERT OR IGNORE INTO emergency_lock_state (id, active) VALUES (1, 0)")
                    row = conn.execute(
                        "SELECT active, triggered_at, expires_at FROM emergency_lock_state WHERE id=1"
                    ).fetchone()
                    is_active = bool(row["active"]) and row["expires_at"] is not None and float(row["expires_at"]) > now
                    triggered_at = row["triggered_at"]
                    expires_at = row["expires_at"]
                    if bool(row["active"]) and not is_active:
                        conn.execute(
                            "UPDATE emergency_lock_state SET active=0, triggered_at=NULL, expires_at=NULL WHERE id=1"
                        )
            with self.emergency_lock_lock:
                self.emergency_lock_active = is_active
                self.emergency_lock_triggered_at = float(triggered_at) if is_active and triggered_at is not None else None
                self.emergency_lock_expires_at = float(expires_at) if is_active and expires_at is not None else None
        except Exception as e:
            logger.error("Could not load Emergency DNS Lock state: %s", e)

    def _persist_emergency_lock_state(self, active, triggered_at=None, expires_at=None):
        with closing(self._get_shield_conn()) as conn:
            with conn:
                conn.execute("""CREATE TABLE IF NOT EXISTS emergency_lock_state (
                    id INTEGER PRIMARY KEY CHECK(id=1),
                    active INTEGER NOT NULL DEFAULT 0,
                    triggered_at REAL,
                    expires_at REAL
                )""")
                conn.execute("""INSERT INTO emergency_lock_state (id, active, triggered_at, expires_at)
                    VALUES (1, ?, ?, ?)
                    ON CONFLICT(id) DO UPDATE SET active=excluded.active,
                        triggered_at=excluded.triggered_at, expires_at=excluded.expires_at""",
                    (1 if active else 0, triggered_at, expires_at))

    def enable_emergency_lock(self):
        now = time.time()
        expires_at = now + 900  # Fixed 15-minute emergency window.
        with self.emergency_lock_lock:
            self._persist_emergency_lock_state(True, now, expires_at)
            self.emergency_lock_active = True
            self.emergency_lock_triggered_at = now
            self.emergency_lock_expires_at = expires_at
        return self.get_emergency_lock_status()

    def disable_emergency_lock(self):
        with self.emergency_lock_lock:
            self._persist_emergency_lock_state(False, None, None)
            self.emergency_lock_active = False
            self.emergency_lock_triggered_at = None
            self.emergency_lock_expires_at = None
        return self.get_emergency_lock_status()

    def expire_emergency_lock_if_needed(self):
        now = time.time()
        with self.emergency_lock_lock:
            expired = self.emergency_lock_active and (
                self.emergency_lock_expires_at is None or now >= self.emergency_lock_expires_at
            )
            if expired:
                try:
                    self._persist_emergency_lock_state(False, None, None)
                    self.emergency_lock_active = False
                    self.emergency_lock_triggered_at = None
                    self.emergency_lock_expires_at = None
                except Exception as e:
                    logger.error("Could not persist Emergency DNS Lock expiry: %s", e)
        return expired

    def is_emergency_lock_active(self):
        now = time.time()
        with self.emergency_lock_lock:
            return bool(self.emergency_lock_active and self.emergency_lock_expires_at and
                        now < self.emergency_lock_expires_at)

    def get_emergency_lock_status(self):
        self.expire_emergency_lock_if_needed()
        now = time.time()
        with self.emergency_lock_lock:
            active = bool(self.emergency_lock_active and self.emergency_lock_expires_at and
                          now < self.emergency_lock_expires_at)
            triggered_at = self.emergency_lock_triggered_at if active else None
            expires_at = self.emergency_lock_expires_at if active else None
        return {
            "active": active,
            "triggered_at": triggered_at,
            "expires_at": expires_at,
            "remaining_seconds": max(0, int(expires_at - now + 0.999)) if active else 0,
            "server_time": now,
        }

    def emit_siem_event(self, event_type, severity="MEDIUM", client_ip="", domain="", details=None, cooldown_sec=15.0):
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

    # ---- 1. Inbound Perimeter & Subnet Lock ----
    def update_perimeter_networks(self, bind_mode, custom_subnet_cidrs_str):
        mode = str(bind_mode or "lan_only").strip().lower()
        if mode not in ("lan_only", "custom_subnets", "all_interfaces"):
            mode = "lan_only"

        compiled = [
            ipaddress.ip_network("127.0.0.0/8"),
            ipaddress.ip_network("::1/128"),
        ]
        if mode == "lan_only":
            compiled = list(RFC1918_AND_LOCAL_NETWORKS)
        elif mode == "custom_subnets":
            raw = str(custom_subnet_cidrs_str or "192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12").replace("\n", ",")
            for cpart in raw.split(","):
                cs = cpart.strip()
                if not cs:
                    continue
                try:
                    net_obj = ipaddress.ip_network(cs, strict=False)
                    if net_obj not in compiled:
                        compiled.append(net_obj)
                except ValueError:
                    pass
            if len(compiled) <= 2:
                compiled = list(RFC1918_AND_LOCAL_NETWORKS)

        with self.perimeter_lock:
            self.compiled_perimeter_networks = compiled
            self.perimeter_ip_verdict_cache.clear()
        return mode

    def check_perimeter_source_ip(self, client_ip, bind_mode="lan_only", domain="", proto="UDP", record_drop=True, log_callback=None):
        """
        O(1) in-memory source-IP perimeter gate executed at the very entry of UDP and TCP port 53 handlers.
        Prevents open-resolver abuse from public/WAN source IPs when bind_mode is 'lan_only' or 'custom_subnets'.
        """
        norm_ip = normalize_ip(client_ip)
        if not norm_ip or norm_ip in ("127.0.0.1", "::1", "localhost"):
            return True

        mode = str(bind_mode or "lan_only").strip().lower()
        if mode == "all_interfaces":
            return True

        with self.perimeter_lock:
            cached_verdict = self.perimeter_ip_verdict_cache.get(norm_ip)
            if cached_verdict is not None:
                allowed = cached_verdict
            else:
                allowed = False
                try:
                    ip_obj = ipaddress.ip_address(norm_ip)
                    if ip_obj.is_loopback:
                        allowed = True
                    elif mode == "lan_only":
                        allowed = any(ip_obj in net for net in RFC1918_AND_LOCAL_NETWORKS)
                    else:
                        allowed = any(ip_obj in net for net in self.compiled_perimeter_networks)
                except ValueError:
                    allowed = False

                if len(self.perimeter_ip_verdict_cache) > 8192:
                    self.perimeter_ip_verdict_cache.clear()
                self.perimeter_ip_verdict_cache[norm_ip] = allowed

            if allowed:
                return True

            if record_drop:
                now = time.time()
                self.perimeter_drops_total += 1
                reason_str = (
                    "External WAN IP dropped (LAN-Only Perimeter Lock)"
                    if mode == "lan_only"
                    else "Source IP outside Custom Subnet Allowlist"
                )
                self.recent_perimeter_drops.appendleft({
                    "timestamp": round(now, 2),
                    "client_ip": norm_ip,
                    "proto": str(proto or "UDP").upper(),
                    "domain": domain or "(port-53-probe)",
                    "reason": reason_str,
                })
                last_log_ts = self.perimeter_drop_log_throttle.get(norm_ip, 0.0)
                if (now - last_log_ts) >= 2.0 or domain:
                    self.perimeter_drop_log_throttle[norm_ip] = now
                    if len(self.perimeter_drop_log_throttle) > 2048:
                        self.perimeter_drop_log_throttle.clear()
                    if callable(log_callback):
                        try:
                            log_callback(
                                norm_ip,
                                domain or "(wan-port53-probe)",
                                str(proto or "UDP").upper(),
                                "block_static",
                                "Perimeter Drop",
                                "Perimeter Subnet Lock",
                            )
                        except Exception:
                            pass
                    self.emit_siem_event(
                        event_type="perimeter_drop",
                        severity="HIGH",
                        client_ip=norm_ip,
                        domain=domain or "(wan-port53-probe)",
                        details={
                            "transport": str(proto or "UDP").upper(),
                            "bind_mode": mode,
                            "reason": reason_str,
                            "total_perimeter_drops": self.perimeter_drops_total,
                        },
                        cooldown_sec=10.0,
                    )
            return False

    # ---- 2. Upstream Geofencing & GeoIP Verification ----
    def load_geo_cache_from_shield_db(self):
        now = time.time()
        seeded = {}
        for k, (cc, cname, org) in VETTED_RESOLVER_GEO_REGISTRY.items():
            seeded[k.lower()] = {
                "ip": k.lower(),
                "country_code": cc,
                "country_name": cname,
                "org": org,
                "verified_at": now,
                "source": "vetted_registry",
            }
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_upstream_geo_cache_schema(sconn)
                    rows = sconn.execute(
                        "SELECT COALESCE(ip, target_key) AS ip, country_code, COALESCE(country_name, '') AS country_name, "
                        "COALESCE(org, '') AS org, COALESCE(verified_at, 0) AS verified_at "
                        "FROM upstream_geo_cache WHERE COALESCE(ip, target_key) IS NOT NULL AND country_code IS NOT NULL"
                    ).fetchall()
                    for r in rows:
                        ip_k = str(r["ip"] or "").strip().lower()
                        cc = str(r["country_code"] or "").strip().upper()
                        if ip_k and cc:
                            seeded[ip_k] = {
                                "ip": ip_k,
                                "country_code": cc,
                                "country_name": str(r["country_name"] or COUNTRY_NAME_BY_CODE.get(cc, cc)).strip(),
                                "org": str(r["org"] or "").strip(),
                                "verified_at": float(r["verified_at"] or now),
                                "source": "shield_db",
                            }
        except Exception as e:
            logger.debug("Geo cache load from shield.db skipped: %s", e)

        with self.geo_lock:
            self.upstream_geo_cache = seeded

    def persist_geo_cache_entries_to_shield_db(self, entries):
        if not entries:
            return
        try:
            rows = [
                (
                    str(e["ip"]).lower(),
                    str(e["ip"]).lower(),
                    str(e["country_code"]).upper(),
                    str(e.get("country_name") or ""),
                    str(e.get("org") or ""),
                    float(e.get("verified_at") or time.time()),
                )
                for e in entries
                if e.get("ip") and e.get("country_code")
            ]
            if not rows:
                return
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_upstream_geo_cache_schema(sconn)
                    sconn.executemany(
                        "INSERT OR REPLACE INTO upstream_geo_cache (ip, target_key, country_code, country_name, org, verified_at) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        rows,
                    )
        except Exception as e:
            logger.debug("Failed writing upstream_geo_cache to shield.db: %s", e)

    def _lookup_local_mmdb_geo(self, ip_str):
        if maxminddb is None:
            return None
        candidate_paths = [
            os.path.join(os.path.dirname(self.cache_db_path) or "data", "GeoLite2-Country.mmdb"),
            "/usr/share/GeoIP/GeoLite2-Country.mmdb",
            "/var/lib/GeoIP/GeoLite2-Country.mmdb",
        ]
        for mpath in candidate_paths:
            if os.path.exists(mpath):
                try:
                    with maxminddb.open_database(mpath) as reader:
                        rec = reader.get(ip_str)
                        if isinstance(rec, dict):
                            cdict = rec.get("country") or rec.get("registered_country") or {}
                            cc = str(cdict.get("iso_code") or "").strip().upper()
                            names = cdict.get("names") or {}
                            cname = str(names.get("en") or COUNTRY_NAME_BY_CODE.get(cc, cc)).strip()
                            if cc:
                                return {
                                    "ip": ip_str.lower(),
                                    "country_code": cc,
                                    "country_name": cname,
                                    "org": "MaxMind GeoLite2 Offline DB",
                                    "verified_at": time.time(),
                                    "source": "mmdb",
                                }
                except Exception:
                    pass
        return None

    def verify_single_upstream_geo_sync(self, host_or_ip, allow_network=True):
        key = str(host_or_ip or "").strip().lower()
        if not key:
            return {
                "ip": "",
                "country_code": "UNKNOWN",
                "country_name": "Unknown",
                "org": "",
                "verified_at": time.time(),
                "source": "none",
            }

        if key in VETTED_RESOLVER_GEO_REGISTRY:
            cc, cname, org = VETTED_RESOLVER_GEO_REGISTRY[key]
            entry = {
                "ip": key,
                "country_code": cc,
                "country_name": cname,
                "org": org,
                "verified_at": time.time(),
                "source": "vetted_registry",
            }
            with self.geo_lock:
                self.upstream_geo_cache[key] = entry
            return entry

        resolved_ip = key
        try:
            ip_obj = ipaddress.ip_address(key)
            if any(ip_obj in net for net in RFC1918_AND_LOCAL_NETWORKS) or ip_obj.is_private or ip_obj.is_loopback:
                entry = {
                    "ip": key,
                    "country_code": "LOCAL",
                    "country_name": "Local Private LAN",
                    "org": "Internal LAN Gateway / Resolver",
                    "verified_at": time.time(),
                    "source": "rfc1918",
                }
                with self.geo_lock:
                    self.upstream_geo_cache[key] = entry
                return entry
        except ValueError:
            with self.geo_lock:
                cached_h = self.upstream_geo_cache.get(key)
            if cached_h and cached_h.get("country_code") not in (None, "", "UNKNOWN"):
                return cached_h
            if allow_network:
                try:
                    infos = socket.getaddrinfo(key, None)
                    for info in infos:
                        cand_ip = info[4][0]
                        if cand_ip:
                            resolved_ip = cand_ip.lower()
                            break
                except Exception:
                    pass
                if resolved_ip in VETTED_RESOLVER_GEO_REGISTRY:
                    cc, cname, org = VETTED_RESOLVER_GEO_REGISTRY[resolved_ip]
                    entry = {
                        "ip": key,
                        "country_code": cc,
                        "country_name": cname,
                        "org": org,
                        "verified_at": time.time(),
                        "source": "vetted_registry",
                    }
                    with self.geo_lock:
                        self.upstream_geo_cache[key] = entry
                        self.upstream_geo_cache[resolved_ip] = entry
                    return entry

        with self.geo_lock:
            cached = self.upstream_geo_cache.get(key) or self.upstream_geo_cache.get(resolved_ip)
        if cached and cached.get("country_code") not in (None, "", "UNKNOWN"):
            return cached

        mmdb_res = self._lookup_local_mmdb_geo(resolved_ip)
        if mmdb_res:
            with self.geo_lock:
                self.upstream_geo_cache[key] = mmdb_res
                self.upstream_geo_cache[resolved_ip] = mmdb_res
            return mmdb_res

        if allow_network:
            for api_url in (
                f"https://ipwho.is/{urllib.parse.quote(resolved_ip)}",
            ):
                try:
                    req = urllib.request.Request(
                        api_url,
                        headers={"User-Agent": "Bastion-DNS-GeoVerifier/1.0", "Accept": "application/json"},
                    )
                    with urllib.request.urlopen(req, timeout=2.0) as resp:
                        data = json.loads(resp.read().decode("utf-8", errors="ignore"))
                    cc = str(data.get("country_code") or data.get("countryCode") or "").strip().upper()
                    cname = str(data.get("country") or COUNTRY_NAME_BY_CODE.get(cc, cc)).strip()
                    conn_info = data.get("connection") if isinstance(data.get("connection"), dict) else {}
                    org = str(
                        data.get("org")
                        or conn_info.get("org")
                        or conn_info.get("isp")
                        or data.get("isp")
                        or "Verified Resolver"
                    ).strip()
                    if len(cc) == 2 and cc.isalpha():
                        entry = {
                            "ip": key,
                            "country_code": cc,
                            "country_name": cname or cc,
                            "org": org,
                            "verified_at": time.time(),
                            "source": "geoip_api",
                        }
                        with self.geo_lock:
                            self.upstream_geo_cache[key] = entry
                            self.upstream_geo_cache[resolved_ip] = entry
                        self.persist_geo_cache_entries_to_shield_db([entry])
                        return entry
                except Exception:
                    continue

        return {
            "ip": key,
            "country_code": "UNKNOWN",
            "country_name": "Unverified / Offline",
            "org": "Custom Upstream",
            "verified_at": time.time(),
            "source": "unverified",
        }

    def evaluate_target_geo(self, target, geo_lock_enabled=False, allowed_cc="US", strict_mode=True):
        host = str(target.get("host") or "").strip().lower()
        info = self.verify_single_upstream_geo_sync(host, allow_network=False)
        cc = str(info.get("country_code") or "UNKNOWN").upper()
        cname = str(info.get("country_name") or COUNTRY_NAME_BY_CODE.get(cc, cc))
        org = str(info.get("org") or "")

        if not geo_lock_enabled:
            allowed = True
            reason = f"Verified {cc} ({cname})" if cc != "UNKNOWN" else "Geofence Lock Disabled"
        elif cc == "LOCAL":
            allowed = True
            reason = "Local Private Subnet Resolver (Permitted)"
        elif cc == allowed_cc:
            allowed = True
            reason = f"Matches Allowed Country ({allowed_cc})"
        elif cc == "UNKNOWN" and not strict_mode:
            allowed = True
            reason = "Unverified IP permitted (Non-strict mode)"
        else:
            allowed = False
            reason = f"Blocked by Geofence ({cc} ≠ Allowed {allowed_cc})"

        return {
            "label": target.get("label") or host,
            "host": host,
            "proto": (target.get("proto") or "udp").upper(),
            "sni": target.get("sni") or "",
            "url": target.get("url") or "",
            "country_code": cc,
            "country_name": cname,
            "org": org,
            "allowed": allowed,
            "status_reason": reason,
        }

    # ---- 3. Unified Policy Overrides ('bypass' & 'block_all' + Group DNS Lock) ----
    def _start_bypass_db_worker(self):
        if self.bypass_db_worker_started:
            return
        self.bypass_db_worker_started = True
        t = threading.Thread(target=self._bypass_db_worker_loop, daemon=True)
        t.start()

    def _enqueue_bypass_db_op(self, fn):
        self._start_bypass_db_worker()
        self.bypass_db_queue.append(fn)
        self.bypass_db_event.set()

    def _bypass_db_worker_loop(self):
        while True:
            self.bypass_db_event.wait(timeout=5.0)
            self.bypass_db_event.clear()
            while self.bypass_db_queue:
                op = self.bypass_db_queue.popleft()
                try:
                    op()
                except Exception as e:
                    logger.error("Background override SQLite write error: %s", e)

    @staticmethod
    def _is_override_active(entry, now_ts):
        exp = entry.get("expires_at")
        return bool(entry.get("schedule_active", True)) and (exp is None or float(exp) > now_ts)

    @staticmethod
    def _override_sort_key(entry):
        exp = entry.get("expires_at")
        return (1, float("inf")) if exp is None else (0, float(exp))

    def _resolve_client_identity(self, raw_ident):
        ident = (raw_ident or "").strip()
        norm_ip = normalize_ip(ident)
        ip_set = {norm_ip} if norm_ip else set()
        disp_name = norm_ip or ident
        ckey = canonical_client_key(disp_name, norm_ip)
        group_ids = {1}
        group_names_map = {1: "All"}

        if self.client_manager is not None:
            try:
                ip_map = self.client_manager.get_ip_client_map(active_window_sec=86400.0)
                cinfo = ip_map.get(norm_ip)
                if not cinfo:
                    for info in ip_map.values():
                        if ident == info.get("mac_address") or norm_ip in [normalize_ip(x) for x in (info.get("ips") or [])]:
                            cinfo = info
                            break
                if cinfo:
                    if cinfo.get("last_ip"):
                        norm_ip = normalize_ip(cinfo["last_ip"])
                    for x in (cinfo.get("ips") or []):
                        nx = normalize_ip(x)
                        if nx:
                            ip_set.add(nx)
                    if norm_ip:
                        ip_set.add(norm_ip)
                    disp_name = (cinfo.get("display_name") or norm_ip or ident).strip()
                    ckey = canonical_client_key(disp_name, norm_ip)

                    for other_ip, other_info in ip_map.items():
                        other_disp = (other_info.get("display_name") or "").strip()
                        if other_disp and canonical_client_key(other_disp, other_ip) == ckey:
                            ip_set.add(normalize_ip(other_ip))
                            for ox in (other_info.get("ips") or []):
                                nox = normalize_ip(ox)
                                if nox:
                                    ip_set.add(nox)

                if norm_ip:
                    gids, _ = self.client_manager.get_client_groups_for_ip(norm_ip)
                    if gids:
                        group_ids = set(int(g) for g in gids)
                with self.client_manager._lock:
                    group_names_map = {
                        int(gid): g["name"]
                        for gid, g in self.client_manager.groups_by_id.items()
                    }
            except Exception as e:
                logger.debug("Error resolving client identity for %s: %s", raw_ident, e)

        return norm_ip, ip_set, ckey, disp_name, group_ids, group_names_map

    # A client override belongs to the devices (MAC addresses) it was set on. The stored IPs
    # only apply while no identified device holds them.
    def _device_macs_for_ips(self, ips):
        if self.client_manager is None:
            return set()
        owners = (self.client_manager.by_ip.get(ip) for ip in ips)
        return {mac for mac in owners if mac and not mac.startswith("ip:")}

    def _override_covers_ip(self, entry, norm_ip):
        if not norm_ip:
            return False
        macs = entry.get("client_macs")
        if macs and self.client_manager is not None:
            # Lock-free dict read: this runs on the DNS query path.
            owner = self.client_manager.by_ip.get(norm_ip)
            if owner and not owner.startswith("ip:"):
                return owner in macs
        return norm_ip == entry.get("client_ip") or norm_ip in entry.get("client_ips", ())

    def _override_identity(self, entry):
        """Where a client override applies now, as (primary_ip, ips, canonical_key)."""
        stored_ip = entry.get("client_ip") or ""
        stored_ips = set(entry.get("client_ips") or ())
        canonical = entry.get("canonical_key") or ""
        macs = entry.get("client_macs")
        cm = self.client_manager
        if not macs or cm is None:
            return stored_ip, stored_ips, canonical

        with cm._lock:
            candidates = stored_ips | ({stored_ip} if stored_ip else set())
            for mac in macs:
                candidates.update(cm.ips_by_mac.get(mac, ()))
            held = {ip for ip in candidates if self._override_covers_ip(entry, ip)}
            if stored_ip in held:
                return stored_ip, held, canonical
            for mac in sorted(macs):
                rec = cm.by_mac.get(mac)
                if not rec:
                    continue
                own = [ip for ip in (rec.get("ips") or []) if ip in held] or sorted(held & cm.ips_by_mac.get(mac, set()))
                if own:
                    last_ip = normalize_ip(rec.get("last_ip") or "")
                    primary = last_ip if last_ip in held else own[0]
                    return primary, held, canonical_client_key(cm._compute_display_name(rec), primary)
        return "", held, ""

    def load_temporary_bypasses_from_shield_db(self):
        now = time.time()
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_temporary_bypasses_schema(sconn)
                    sconn.execute("DELETE FROM temporary_bypasses WHERE duration_mode = 'timer' AND expires_at IS NOT NULL AND expires_at <= ?", (now,))
                    rows = sconn.execute(
                        "SELECT id, COALESCE(override_type, 'bypass') AS override_type, "
                        "COALESCE(client_ip, '') AS client_ip, group_id, "
                        "COALESCE(target_label, '') AS target_label, expires_at, COALESCE(reason, '') AS reason, "
                        "COALESCE(duration_mode, 'permanent') AS duration_mode, schedule_start_min, schedule_end_min, "
                        "COALESCE(schedule_days, '') AS schedule_days, COALESCE(timezone, '') AS timezone, "
                        "COALESCE(client_macs, '') AS client_macs "
                        "FROM temporary_bypasses ORDER BY id ASC"
                    ).fetchall()

            loaded = []
            backfill = []
            max_id = self.next_bypass_id
            seen_group_block_all = set()

            for r in rows:
                bid = int(r["id"])
                max_id = max(max_id, bid)
                otype = "block_all" if str(r["override_type"] or "bypass").lower() == "block_all" else "bypass"
                cip = normalize_ip(r["client_ip"])
                gid = int(r["group_id"]) if r["group_id"] is not None else None
                tlabel = (r["target_label"] or "").strip()
                exp_val = float(r["expires_at"]) if r["expires_at"] is not None else None
                mode = str(r["duration_mode"] or ("timer" if exp_val else "permanent")).lower()

                if gid is not None:
                    gname = tlabel.replace("Group:", "").strip() or f"Group #{gid}"
                    if self.client_manager is not None:
                        with self.client_manager._lock:
                            if gid in self.client_manager.groups_by_id:
                                gname = self.client_manager.groups_by_id[gid]["name"]
                    if not tlabel:
                        tlabel = f"Group: {gname}"
                    if otype == "block_all":
                        seen_group_block_all.add(gid)
                    loaded.append({
                        "id": bid,
                        "override_type": otype,
                        "client_ip": "",
                        "client_ips": set(),
                        "canonical_key": "",
                        "group_id": gid,
                        "group_name": gname,
                        "target_label": tlabel,
                        "expires_at": exp_val,
                        "duration_mode": mode,
                        "schedule_start_min": r["schedule_start_min"],
                        "schedule_end_min": r["schedule_end_min"],
                        "schedule_days": r["schedule_days"] or "",
                        "timezone": r["timezone"] or "",
                        "schedule_active": self._schedule_rule_active(mode, r["schedule_start_min"], r["schedule_end_min"], r["schedule_days"], r["timezone"], exp_val, now),
                        "reason": (r["reason"] or "").strip(),
                    })
                elif cip:
                    primary_ip, ip_set, ckey, disp_name, gids, _ = self._resolve_client_identity(cip)
                    macs = {m for m in str(r["client_macs"] or "").split(",") if m}
                    if macs:
                        # The saved IP may belong to another device by now.
                        primary_ip, ip_set = cip, {cip}
                    else:
                        # Saved by an older version: tie it to whoever holds the address now.
                        macs = self._device_macs_for_ips(ip_set or {cip})
                        if macs:
                            backfill.append((",".join(sorted(macs)), bid))
                    if not tlabel:
                        tlabel = f"{disp_name} ({primary_ip})" if disp_name != primary_ip else primary_ip
                    loaded.append({
                        "id": bid,
                        "override_type": otype,
                        "client_ip": primary_ip or cip,
                        "client_ips": ip_set or {cip},
                        "client_macs": macs,
                        "canonical_key": ckey,
                        "client_group_ids": gids,
                        "group_id": None,
                        "group_name": "",
                        "target_label": tlabel,
                        "expires_at": exp_val,
                        "duration_mode": mode,
                        "schedule_start_min": r["schedule_start_min"],
                        "schedule_end_min": r["schedule_end_min"],
                        "schedule_days": r["schedule_days"] or "",
                        "timezone": r["timezone"] or "",
                        "schedule_active": self._schedule_rule_active(mode, r["schedule_start_min"], r["schedule_end_min"], r["schedule_days"], r["timezone"], exp_val, now),
                        "reason": (r["reason"] or "").strip(),
                    })

            if self.client_manager is not None:
                with self.client_manager._lock:
                    for gid, grp in self.client_manager.groups_by_id.items():
                        int_gid = int(gid)
                        if bool(int(grp.get("block_all_access") or 0)) and int_gid not in seen_group_block_all:
                            max_id += 1
                            gname = grp["name"]
                            loaded.append({
                                "id": max_id,
                                "override_type": "block_all",
                                "client_ip": "",
                                "client_ips": set(),
                                "canonical_key": "",
                                "group_id": int_gid,
                                "group_name": gname,
                                "target_label": f"Group: {gname}",
                                "expires_at": None,
                                "reason": "Group DNS Lock",
                            })

            loaded.sort(key=self._override_sort_key)
            with self.bypass_lock:
                self.active_bypasses = loaded
                self.next_bypass_id = max_id + 1

            if backfill:
                def _db_backfill_devices():
                    with closing(self._get_shield_conn()) as sconn:
                        with sconn:
                            sconn.executemany("UPDATE temporary_bypasses SET client_macs = ? WHERE id = ?", backfill)

                self._enqueue_bypass_db_op(_db_backfill_devices)
        except Exception as e:
            logger.error("Failed loading temporary_bypasses from shield.db: %s", e)

    def sync_group_killswitch_override(self, group_id, enabled):
        if self.client_manager is None:
            return
        with self.client_manager._lock:
            resolved_gid = self.client_manager.resolve_group_id_locked(group_id)
            if resolved_gid is None:
                return
            gname = self.client_manager.groups_by_id[resolved_gid]["name"]

        now = time.time()
        with self.bypass_lock:
            self.active_bypasses = [b for b in self.active_bypasses if self._is_override_active(b, now)]
            self.active_bypasses = [
                b for b in self.active_bypasses
                if not (b.get("group_id") is not None and int(b["group_id"]) == int(resolved_gid))
            ]

            if enabled:
                bid = self.next_bypass_id
                self.next_bypass_id += 1
                target_label = f"Group: {gname}"
                self.active_bypasses.append({
                    "id": bid,
                    "override_type": "block_all",
                    "client_ip": "",
                    "client_ips": set(),
                    "canonical_key": "",
                    "group_id": int(resolved_gid),
                    "group_name": gname,
                    "target_label": target_label,
                    "expires_at": None,
                    "reason": "Group DNS Lock",
                })
                self.active_bypasses.sort(key=self._override_sort_key)

                def _db_sync_on():
                    with closing(self._get_shield_conn()) as sconn:
                        with sconn:
                            ensure_temporary_bypasses_schema(sconn)
                            sconn.execute("DELETE FROM temporary_bypasses WHERE group_id = ?", (int(resolved_gid),))
                            sconn.execute(
                                "INSERT OR REPLACE INTO temporary_bypasses "
                                "(id, override_type, client_ip, group_id, target_label, expires_at, reason) "
                                "VALUES (?, 'block_all', '', ?, ?, NULL, 'Group DNS Lock')",
                                (bid, int(resolved_gid), target_label)
                            )
                self._enqueue_bypass_db_op(_db_sync_on)
            else:
                def _db_sync_off():
                    with closing(self._get_shield_conn()) as sconn:
                        with sconn:
                            ensure_temporary_bypasses_schema(sconn)
                            sconn.execute("DELETE FROM temporary_bypasses WHERE group_id = ?", (int(resolved_gid),))
                self._enqueue_bypass_db_op(_db_sync_off)

    def create_temporary_bypass(self, client_ip=None, group_id=None, duration="15m", reason="", override_type="bypass",
                               duration_mode=None, schedule_start_min=None, schedule_end_min=None,
                               schedule_days=None, timezone=""):
        otype = "block_all" if str(override_type or "bypass").strip().lower() in ("block_all", "block", "killswitch") else "bypass"
        type_label = "Block All Access" if otype == "block_all" else "Temp Bypass"

        now = time.time()
        mode = str(duration_mode or ("permanent" if str(duration).lower() in ("indefinite", "permanent", "0") else "timer")).lower()
        if mode not in ("permanent", "timer", "scheduled"):
            return False, "Invalid duration mode"
        duration_sec = parse_override_duration_seconds(duration) if mode == "timer" else None
        if mode == "timer" and not duration_sec:
            return False, "Timer duration must be greater than zero"
        expires_at = (now + duration_sec) if duration_sec is not None else None
        if mode == "scheduled":
            try:
                schedule_start_min, schedule_end_min = int(schedule_start_min), int(schedule_end_min)
                schedule_days = self._normalize_schedule_days(schedule_days)
            except (ValueError, TypeError):
                return False, "Schedule needs valid times and weekdays"
            if not (0 <= schedule_start_min <= 1439 and 0 <= schedule_end_min <= 1439) or schedule_start_min == schedule_end_min or not schedule_days:
                return False, "Schedule needs a non-empty time window and at least one day"
            schedule_days = ",".join(map(str, schedule_days))
        else:
            schedule_start_min = schedule_end_min = None
            schedule_days = ""
        clean_reason = (reason or "").strip()

        raw_cip = (client_ip or "").strip()
        resolved_gid = None
        group_name = ""

        if group_id is not None and str(group_id).strip() != "":
            if self.client_manager is not None:
                with self.client_manager._lock:
                    resolved_gid = self.client_manager.resolve_group_id_locked(group_id)
                    if resolved_gid is not None:
                        group_name = self.client_manager.groups_by_id[resolved_gid]["name"]
            if resolved_gid is None:
                try:
                    resolved_gid = int(group_id)
                    group_name = "All" if resolved_gid == 1 else f"Group #{resolved_gid}"
                except (ValueError, TypeError):
                    return False, f"Invalid group_id '{group_id}'"

        with self.bypass_lock:
            self.active_bypasses = [b for b in self.active_bypasses if self._is_override_active(b, now)]

            if resolved_gid is not None:
                for b in self.active_bypasses:
                    b_type = b.get("override_type", "bypass")
                    if b.get("group_id") is not None and int(b["group_id"]) == int(resolved_gid) and b_type == otype:
                        rem_txt = "Indefinite" if b.get("expires_at") is None else f"{max(1, int(round((b['expires_at'] - now) / 60)))}m remaining"
                        return False, f"Group '{group_name}' already has an active {type_label} ({rem_txt})"
                    if int(resolved_gid) != 1 and b.get("group_id") == 1 and b_type == otype:
                        return False, f"All devices already have an active {type_label} via group 'All'"

                subsumed_ids = []
                kept = []
                for b in self.active_bypasses:
                    if b.get("group_id") is not None and int(b["group_id"]) == int(resolved_gid):
                        subsumed_ids.append(int(b["id"]))
                        continue
                    if b.get("group_id") is None:
                        b_gids = b.get("client_group_ids") or set()
                        if not b_gids and b.get("client_ip") and self.client_manager is not None:
                            b_gids, _ = self.client_manager.get_client_groups_for_ip(b["client_ip"])
                        if int(resolved_gid) == 1 or int(resolved_gid) in b_gids:
                            subsumed_ids.append(int(b["id"]))
                            continue
                    kept.append(b)
                self.active_bypasses = kept

                bid = self.next_bypass_id
                self.next_bypass_id += 1
                target_label = f"Group: {group_name}"
                entry = {
                    "id": bid,
                    "override_type": otype,
                    "client_ip": "",
                    "client_ips": set(),
                    "canonical_key": "",
                    "group_id": int(resolved_gid),
                    "group_name": group_name,
                    "target_label": target_label,
                    "expires_at": expires_at,
                    "duration_mode": mode,
                    "schedule_start_min": schedule_start_min,
                    "schedule_end_min": schedule_end_min,
                    "schedule_days": schedule_days,
                    "timezone": timezone or "",
                    "schedule_active": self._schedule_rule_active(mode, schedule_start_min, schedule_end_min, schedule_days, timezone, expires_at, now),
                    "reason": clean_reason,
                }
                self.active_bypasses.append(entry)
                self.active_bypasses.sort(key=self._override_sort_key)

                if self.client_manager is not None:
                    if otype == "block_all" and expires_at is None:
                        self.client_manager.set_group_killswitch(resolved_gid, True)
                    elif otype == "bypass":
                        self.client_manager.set_group_killswitch(resolved_gid, False)

                def _db_insert_group():
                    with closing(self._get_shield_conn()) as sconn:
                        with sconn:
                            ensure_temporary_bypasses_schema(sconn)
                            sconn.execute("DELETE FROM temporary_bypasses WHERE group_id = ?", (int(resolved_gid),))
                            if subsumed_ids:
                                sconn.executemany("DELETE FROM temporary_bypasses WHERE id = ?", [(x,) for x in subsumed_ids])
                            sconn.execute(
                                "INSERT OR REPLACE INTO temporary_bypasses "
                                "(id, override_type, client_ip, group_id, target_label, expires_at, reason, duration_mode, schedule_start_min, schedule_end_min, schedule_days, timezone) "
                                "VALUES (?, ?, '', ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                                (bid, otype, int(resolved_gid), target_label, expires_at, clean_reason, mode, schedule_start_min, schedule_end_min, schedule_days, timezone or "")
                            )

                self._enqueue_bypass_db_op(_db_insert_group)
                logger.info("Created group %s #%d for %s (expires_at=%s)", type_label, bid, target_label, expires_at)
                return True, self.get_active_bypasses()

            if not raw_cip:
                return False, "Must specify either client_ip or group_id"

            primary_ip, ip_set, ckey, disp_name, client_gids, group_names_map = self._resolve_client_identity(raw_cip)
            if not primary_ip:
                return False, f"Invalid client identifier '{raw_cip}'"

            for b in self.active_bypasses:
                bgid = b.get("group_id")
                if bgid is not None and (int(bgid) == 1 or int(bgid) in client_gids):
                    b_type = b.get("override_type", "bypass")
                    gname = b.get("group_name") or group_names_map.get(int(bgid)) or f"Group #{bgid}"
                    if b_type == otype:
                        state_word = "in Block All Access" if otype == "block_all" else "bypassed"
                        return False, f"Client '{disp_name}' is already {state_word} via group '{gname}'"
                    else:
                        other_word = "Block All Access" if b_type == "block_all" else "Temp Bypass"
                        return False, f"Client '{disp_name}' is currently under group '{gname}' {other_word} (revoke the group override first)"

            replaced_ids = []
            kept_client = []
            for b in self.active_bypasses:
                if b.get("group_id") is None:
                    held_ip, held_ips, held_key = self._override_identity(b)
                    overlap_ips = ip_set & (held_ips or {held_ip})
                    same_canon = bool(ckey and held_key and ckey == held_key)
                    if overlap_ips or same_canon:
                        b_type = b.get("override_type", "bypass")
                        if b_type == otype:
                            rem_txt = "Indefinite" if b.get("expires_at") is None else f"{max(1, int(round((b['expires_at'] - now) / 60)))}m remaining"
                            return False, f"Client '{disp_name}' already has an active {type_label} ({rem_txt})"
                        else:
                            replaced_ids.append(int(b["id"]))
                            continue
                kept_client.append(b)
            self.active_bypasses = kept_client

            bid = self.next_bypass_id
            self.next_bypass_id += 1
            target_label = f"{disp_name} ({primary_ip})" if (disp_name and disp_name != primary_ip) else primary_ip
            macs = self._device_macs_for_ips(ip_set)
            entry = {
                "id": bid,
                "override_type": otype,
                "client_ip": primary_ip,
                "client_ips": set(ip_set),
                "client_macs": macs,
                "canonical_key": ckey,
                "client_group_ids": set(client_gids),
                "group_id": None,
                "group_name": "",
                "target_label": target_label,
                "expires_at": expires_at,
                "duration_mode": mode,
                "schedule_start_min": schedule_start_min,
                "schedule_end_min": schedule_end_min,
                "schedule_days": schedule_days,
                "timezone": timezone or "",
                "schedule_active": self._schedule_rule_active(mode, schedule_start_min, schedule_end_min, schedule_days, timezone, expires_at, now),
                "reason": clean_reason,
            }
            self.active_bypasses.append(entry)
            self.active_bypasses.sort(key=self._override_sort_key)

            def _db_insert_client():
                with closing(self._get_shield_conn()) as sconn:
                    with sconn:
                        ensure_temporary_bypasses_schema(sconn)
                        if replaced_ids:
                            sconn.executemany("DELETE FROM temporary_bypasses WHERE id = ?", [(x,) for x in replaced_ids])
                        sconn.execute(
                            "INSERT OR REPLACE INTO temporary_bypasses "
                            "(id, override_type, client_ip, group_id, target_label, expires_at, reason, duration_mode, schedule_start_min, schedule_end_min, schedule_days, timezone, client_macs) "
                            "VALUES (?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            (bid, otype, primary_ip, target_label, expires_at, clean_reason, mode, schedule_start_min, schedule_end_min, schedule_days, timezone or "", ",".join(sorted(macs)))
                        )

            self._enqueue_bypass_db_op(_db_insert_client)
            logger.info("Created client %s #%d for %s (expires_at=%s)", type_label, bid, target_label, expires_at)
            return True, self.get_active_bypasses()

    def revoke_temporary_bypass(self, bypass_id):
        try:
            bid = int(bypass_id)
        except (ValueError, TypeError):
            return False, "Invalid override id"

        revoked_entry = None
        with self.bypass_lock:
            kept = []
            for b in self.active_bypasses:
                if int(b["id"]) == bid:
                    revoked_entry = b
                else:
                    kept.append(b)
            self.active_bypasses = kept

        if revoked_entry and revoked_entry.get("group_id") is not None and revoked_entry.get("override_type") == "block_all":
            if self.client_manager is not None:
                self.client_manager.set_group_killswitch(revoked_entry["group_id"], False)

        def _db_delete():
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_temporary_bypasses_schema(sconn)
                    sconn.execute("DELETE FROM temporary_bypasses WHERE id = ?", (bid,))

        self._enqueue_bypass_db_op(_db_delete)
        logger.info("Revoked policy override #%d", bid)
        return True, self.get_active_bypasses()

    def purge_client_overrides(self, client_ips, client_keys):
        """Remove client-scoped overrides for identities being purged."""
        ips = {normalize_ip(ip) for ip in (client_ips or []) if normalize_ip(ip)}
        keys = {str(key).strip().lower() for key in (client_keys or []) if str(key).strip()}
        removed_ids = []
        with self.bypass_lock:
            kept = []
            for entry in self.active_bypasses:
                entry_ips = {normalize_ip(ip) for ip in (entry.get("client_ips") or []) if normalize_ip(ip)}
                client_ip = normalize_ip(entry.get("client_ip") or "")
                canonical = str(entry.get("canonical_key") or "").strip().lower()
                macs = entry.get("client_macs")
                if macs:
                    matches = any(mac.lower() in keys for mac in macs)
                else:
                    matches = bool(ips & (entry_ips | ({client_ip} if client_ip else set()))) or canonical in keys
                matches = matches and entry.get("group_id") is None
                if matches:
                    removed_ids.append(int(entry.get("id") or 0))
                else:
                    kept.append(entry)
            self.active_bypasses = kept

        def _db_delete_client_overrides():
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_temporary_bypasses_schema(sconn)
                    if removed_ids:
                        marks = ",".join("?" for _ in removed_ids)
                        sconn.execute(f"DELETE FROM temporary_bypasses WHERE id IN ({marks})", tuple(removed_ids))
                    if ips:
                        marks = ",".join("?" for _ in ips)
                        sconn.execute(
                            f"DELETE FROM temporary_bypasses WHERE group_id IS NULL AND COALESCE(client_macs, '') = '' AND client_ip IN ({marks})",
                            tuple(sorted(ips)),
                        )

        self._enqueue_bypass_db_op(_db_delete_client_overrides)
        self.evaluate_policy_schedules()
        return len(removed_ids)

    def cleanup_expired_bypasses(self):
        now = time.time()
        expired_entries = []
        with self.bypass_lock:
            remaining = []
            for b in self.active_bypasses:
                exp = b.get("expires_at")
                if exp is not None and float(exp) <= now:
                    expired_entries.append(b)
                else:
                    remaining.append(b)
            if expired_entries:
                self.active_bypasses = remaining

        if expired_entries:
            for exp_b in expired_entries:
                if exp_b.get("group_id") is not None and exp_b.get("override_type") == "block_all":
                    if self.client_manager is not None:
                        self.client_manager.set_group_killswitch(exp_b["group_id"], False)

            def _db_prune():
                with closing(self._get_shield_conn()) as sconn:
                    with sconn:
                        ensure_temporary_bypasses_schema(sconn)
                        sconn.execute("DELETE FROM temporary_bypasses WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
                logger.info("Expired %d policy override timer(s); normal Shield policy resumed.", len(expired_entries))

            self._enqueue_bypass_db_op(_db_prune)

        return len(expired_entries)

    def get_active_bypasses(self):
        now = time.time()
        out = []
        with self.bypass_lock:
            for b in self.active_bypasses:
                exp = b.get("expires_at")
                if exp is not None:
                    rem = int(max(0, round(float(exp) - now)))
                    if rem <= 0:
                        continue
                else:
                    rem = None

                client_ip, client_ips, canonical_key = self._override_identity(b)
                out.append({
                    "id": int(b["id"]),
                    "override_type": b.get("override_type") or "bypass",
                    "client_ip": client_ip,
                    "client_ips": sorted(client_ips),
                    "canonical_key": canonical_key,
                    "group_id": b.get("group_id"),
                    "group_name": b.get("group_name") or "",
                    "target_type": "group" if b.get("group_id") is not None else "client",
                    "target_label": b.get("target_label") or "",
                    "expires_at": float(exp) if exp is not None else None,
                    "duration_mode": b.get("duration_mode") or ("timer" if exp is not None else "permanent"),
                    "schedule_start_min": b.get("schedule_start_min"),
                    "schedule_end_min": b.get("schedule_end_min"),
                    "schedule_days": b.get("schedule_days") or "",
                    "timezone": b.get("timezone") or "",
                    "schedule_active": bool(b.get("schedule_active", True)),
                    "is_indefinite": exp is None and b.get("duration_mode", "permanent") == "permanent",
                    "remaining_seconds": rem,
                    "reason": b.get("reason") or "",
                })
        return out

    def check_active_override(self, norm_ip, active_group_ids, override_type="bypass"):
        if not self.active_bypasses:
            return None
        with self.bypass_lock:
            if not self.active_bypasses:
                return None
            for b in self.active_bypasses:
                if (b.get("override_type") or "bypass") != override_type:
                    continue
                if not b.get("schedule_active", True):
                    continue
                gid = b.get("group_id")
                if gid is not None and (int(gid) == 1 or int(gid) in active_group_ids):
                    return b
                if self._override_covers_ip(b, norm_ip):
                    return b
        return None

    def check_emergency_quarantine(self, norm_ip, active_group_ids):
        if not self.active_bypasses:
            return None
        with self.bypass_lock:
            if not self.active_bypasses:
                return None
            for entry in self.active_bypasses:
                if entry.get("override_type") != "block_all" or not entry.get("schedule_active", True):
                    continue
                reason = str(entry.get("reason") or "").lower()
                if "auto-quarantine" not in reason and "auto-isolat" not in reason:
                    continue
                gid = entry.get("group_id")
                if gid is not None and (int(gid) == 1 or int(gid) in active_group_ids):
                    return entry
                if self._override_covers_ip(entry, norm_ip):
                    return entry
        return None

    def _classify_active_overrides_fast(self, norm_ip, active_group_ids):
        if not self.active_bypasses:
            return None, None, None
        emergency_entry = None
        bypass_entry = None
        block_all_entry = None
        with self.bypass_lock:
            if not self.active_bypasses:
                return None, None, None
            for entry in self.active_bypasses:
                if not entry.get("schedule_active", True):
                    continue
                gid = entry.get("group_id")
                applies = (gid is not None and (int(gid) == 1 or int(gid) in active_group_ids)) or (
                    self._override_covers_ip(entry, norm_ip)
                )
                if not applies:
                    continue
                otype = entry.get("override_type") or "bypass"
                if otype == "bypass":
                    if bypass_entry is None:
                        bypass_entry = entry
                elif otype == "block_all":
                    if block_all_entry is None:
                        block_all_entry = entry
                    if emergency_entry is None:
                        reason = str(entry.get("reason") or "").lower()
                        if "auto-quarantine" in reason or "auto-isolat" in reason:
                            emergency_entry = entry
        return emergency_entry, bypass_entry, block_all_entry

    @staticmethod
    def _schedule_rule_active(mode, start_min, end_min, days, timezone_name="", expires_at=None, now_ts=None):
        now_ts = time.time() if now_ts is None else float(now_ts)
        mode = str(mode or "permanent").lower()
        if mode == "timer":
            return expires_at is None or float(expires_at) > now_ts
        if mode != "scheduled":
            return True
        try:
            tz = ZoneInfo(str(timezone_name)) if timezone_name else datetime.now().astimezone().tzinfo
            now = datetime.fromtimestamp(now_ts, tz=tz)
            start, end = int(start_min), int(end_min)
            active_days = {int(v) for v in str(days or "").split(",") if v.strip().isdigit() and 0 <= int(v) <= 6}
            if not active_days or not (0 <= start <= 1439 and 0 <= end <= 1439) or start == end:
                return False
            minute = now.hour * 60 + now.minute
            if start < end:
                return now.weekday() in active_days and start <= minute < end
            return (now.weekday() in active_days and minute >= start) or ((now.weekday() - 1) % 7 in active_days and minute < end)
        except (ValueError, TypeError, ZoneInfoNotFoundError):
            return False

    @staticmethod
    def _normalize_schedule_days(days):
        values = str(days).split(",") if isinstance(days, str) else (days or [])
        return sorted({int(v) for v in values if str(v).strip().isdigit() and 0 <= int(v) <= 6})

    def set_timed_service_policy(self, scope_type, scope_id, service_id, blocked, duration_mode="permanent",
                                 duration="15m", schedule_start_min=None, schedule_end_min=None,
                                 schedule_days=None, timezone=""):
        scope_type = str(scope_type or "").lower()
        scope_id = str(scope_id or "").strip().lower()
        service_id = str(service_id or "").strip().lower()
        mode = str(duration_mode or "permanent").lower()
        if scope_type not in ("client", "group") or not scope_id or service_id not in SERVICES_BY_ID:
            return False, "Invalid service policy target"
        if mode not in ("permanent", "timer", "scheduled"):
            return False, "Invalid duration mode"
        expires_at = None
        if mode == "timer":
            seconds = parse_override_duration_seconds(duration)
            if not seconds:
                return False, "Timer duration must be greater than zero"
            expires_at = time.time() + seconds
        if mode == "scheduled":
            try:
                start, end = int(schedule_start_min), int(schedule_end_min)
                days = self._normalize_schedule_days(schedule_days)
            except (ValueError, TypeError):
                return False, "Schedule needs valid times and weekdays"
            if not (0 <= start <= 1439 and 0 <= end <= 1439) or start == end or not days:
                return False, "Schedule needs a non-empty time window and at least one day"
            schedule_start_min, schedule_end_min = start, end
            schedule_days = ",".join(map(str, days))
        else:
            schedule_start_min = schedule_end_min = None
            schedule_days = ""
        if mode != "permanent" and blocked and self.client_manager is not None:
            if scope_type == "group":
                ok, err = self.client_manager.update_group_services(scope_id, service_id=service_id, blocked=False)
            else:
                ok, err = self.client_manager.update_client_services(scope_id, service_id=service_id, blocked=False)
            if not ok:
                return False, err
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_timed_service_policies_schema(sconn)
                    sconn.execute("DELETE FROM timed_service_policies WHERE scope_type=? AND scope_id=? AND service_id=?", (scope_type, scope_id, service_id))
                    sconn.execute("""INSERT INTO timed_service_policies
                        (scope_type,scope_id,service_id,blocked,duration_mode,expires_at,schedule_start_min,schedule_end_min,schedule_days,timezone)
                        VALUES (?,?,?,?,?,?,?,?,?,?)""", (scope_type, scope_id, service_id, 1 if blocked else 0, mode,
                        expires_at, schedule_start_min, schedule_end_min, schedule_days, timezone or ""))
            self.evaluate_policy_schedules()
            return True, {"duration_mode": mode, "expires_at": expires_at, "schedule_start_min": schedule_start_min,
                          "schedule_end_min": schedule_end_min, "schedule_days": schedule_days, "timezone": timezone or ""}
        except Exception as e:
            logger.error("Failed saving timed service policy: %s", e)
            return False, str(e)

    def get_timed_service_policies(self):
        now = time.time()
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_timed_service_policies_schema(sconn)
                    rows = sconn.execute("SELECT * FROM timed_service_policies ORDER BY scope_type,scope_id,service_id").fetchall()
            out = []
            for r in rows:
                active = self._schedule_rule_active(r["duration_mode"], r["schedule_start_min"], r["schedule_end_min"], r["schedule_days"], r["timezone"], r["expires_at"], now)
                out.append({"scope_type": r["scope_type"], "scope_id": r["scope_id"], "service_id": r["service_id"],
                    "blocked": bool(r["blocked"]), "duration_mode": r["duration_mode"], "expires_at": r["expires_at"],
                    "schedule_start_min": r["schedule_start_min"], "schedule_end_min": r["schedule_end_min"],
                    "schedule_days": r["schedule_days"] or "", "timezone": r["timezone"] or "", "schedule_active": active,
                    "remaining_seconds": max(0, int(float(r["expires_at"]) - now)) if r["expires_at"] is not None else None})
            return out
        except Exception as e:
            logger.error("Failed listing timed service policies: %s", e)
            return []

    def sync_permanent_service_policies(self, scope_type, scope_id, service_ids):
        scope_type, scope_id = str(scope_type).lower(), str(scope_id).lower()
        try:
            clean_ids = sorted({str(s).strip().lower() for s in (service_ids or []) if str(s).strip().lower() in SERVICES_BY_ID})
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_timed_service_policies_schema(sconn)
                    if scope_type == "client":
                        sconn.execute("DELETE FROM timed_service_policies WHERE scope_type=? AND scope_id=? AND NOT (blocked=0 AND duration_mode='permanent')", (scope_type, scope_id))
                        for sid in clean_ids:
                            sconn.execute("DELETE FROM timed_service_policies WHERE scope_type=? AND scope_id=? AND service_id=?", (scope_type, scope_id, sid))
                    else:
                        sconn.execute("DELETE FROM timed_service_policies WHERE scope_type=? AND scope_id=?", (scope_type, scope_id))
                    if clean_ids:
                        sconn.executemany("INSERT INTO timed_service_policies (scope_type,scope_id,service_id,blocked,duration_mode) VALUES (?,?,?,1,'permanent')",
                                          [(scope_type, scope_id, sid) for sid in clean_ids])
            self.evaluate_policy_schedules()
            return True
        except Exception as e:
            logger.error("Failed syncing permanent service policies: %s", e)
            return False

    def sync_permanent_service_policy(self, scope_type, scope_id, service_id, blocked):
        """Synchronize one permanent service toggle without disturbing other timed rules."""
        scope_type = str(scope_type or "").strip().lower()
        scope_id = str(scope_id or "").strip().lower()
        service_id = str(service_id or "").strip().lower()
        if scope_type not in ("client", "group") or not scope_id or service_id not in SERVICES_BY_ID:
            return False
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_timed_service_policies_schema(sconn)
                    sconn.execute(
                        "DELETE FROM timed_service_policies WHERE scope_type=? AND scope_id=? AND service_id=?",
                        (scope_type, scope_id, service_id),
                    )
                    if blocked:
                        sconn.execute(
                            "INSERT INTO timed_service_policies "
                            "(scope_type,scope_id,service_id,blocked,duration_mode) VALUES (?,?,?,1,'permanent')",
                            (scope_type, scope_id, service_id),
                        )
            self.evaluate_policy_schedules()
            return True
        except Exception as e:
            logger.error("Failed syncing permanent service policy %s/%s/%s: %s", scope_type, scope_id, service_id, e)
            return False

    def wipe_all_client_service_rules_for_group(self, group_id):
        """
        Atomically deletes ALL client-level service block rules (across ALL services—permanent,
        timed, or scheduled) for every member belonging to `group_id` in shield.db, cache.db,
        and in-memory ClientManager lookup tables so the Group policy becomes the sole source
        of truth. Returns the integer count of wiped client-level rules.
        """
        if self.client_manager is None:
            return 0
        try:
            with self.client_manager._lock:
                gid = self.client_manager.resolve_group_id_locked(group_id)
                if gid is None:
                    return 0

                if int(gid) == int(self.client_manager.all_group_id):
                    member_macs = set(self.client_manager.by_mac.keys()) | set(self.client_manager.member_groups.keys())
                else:
                    member_macs = {
                        mac for mac, gids in self.client_manager.member_groups.items()
                        if int(gid) in gids
                    }

                member_keys = set()
                for mac in member_macs:
                    m_low = str(mac or "").strip().lower()
                    if not m_low:
                        continue
                    member_keys.add(m_low)
                    rec = self.client_manager.by_mac.get(mac)
                    if rec:
                        disp = self.client_manager._compute_display_name(rec)
                        ckey = canonical_client_key(disp, rec.get("last_ip") or mac)
                        if ckey:
                            member_keys.add(ckey.lower())
                        for ip in rec.get("ips") or []:
                            nip = normalize_ip(ip)
                            if nip:
                                member_keys.add(nip)
                                member_keys.add(f"ip:{nip}")
                    elif m_low.startswith("ip:"):
                        nip = normalize_ip(m_low[3:])
                        if nip:
                            member_keys.add(nip)

                if not member_keys:
                    return 0

                mem_wiped_pairs = set()
                for raw_k in list(self.client_manager.client_blocked_services.keys()):
                    rk_low = str(raw_k).strip().lower()
                    if rk_low in member_keys:
                        svcs = self.client_manager.client_blocked_services.pop(raw_k, None) or set()
                        for sid in svcs:
                            mem_wiped_pairs.add((rk_low, sid))

                for raw_k in list(self.client_manager.timed_client_service_overrides.keys()):
                    rk_low = str(raw_k).strip().lower()
                    if rk_low in member_keys:
                        ov_map = self.client_manager.timed_client_service_overrides.pop(raw_k, None) or {}
                        for sid in ov_map:
                            mem_wiped_pairs.add((rk_low, sid))

                self.client_manager._rebuild_compiled_client_policies_locked()
                for rec in self.client_manager.by_mac.values():
                    self.client_manager._decorate_client_groups_locked(rec)

            sorted_keys = sorted(member_keys)
            placeholders = ",".join("?" for _ in sorted_keys)
            db_deleted_count = 0

            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_timed_service_policies_schema(sconn)
                    cur_timed = sconn.execute(
                        f"DELETE FROM timed_service_policies WHERE scope_type='client' "
                        f"AND LOWER(scope_id) IN ({placeholders})",
                        tuple(sorted_keys),
                    )
                    db_deleted_count += max(0, int(cur_timed.rowcount or 0))
                    try:
                        cur_cbs = sconn.execute(
                            f"DELETE FROM client_blocked_services "
                            f"WHERE LOWER(client_key) IN ({placeholders})",
                            tuple(sorted_keys),
                        )
                        db_deleted_count += max(0, int(cur_cbs.rowcount or 0))
                    except Exception:
                        pass

            try:
                with closing(self.client_manager._get_conn()) as cconn:
                    with cconn:
                        cconn.execute(
                            f"DELETE FROM client_blocked_services "
                            f"WHERE LOWER(client_key) IN ({placeholders})",
                            tuple(sorted_keys),
                        )
            except Exception:
                pass

            self.evaluate_policy_schedules()
            wiped_count = max(db_deleted_count, len(mem_wiped_pairs))
            if wiped_count > 0:
                logger.info(
                    "Group %s wiped %d client-level service rule(s) across all services for %d member keys",
                    group_id, wiped_count, len(sorted_keys)
                )
            return wiped_count
        except Exception as e:
            logger.error("Failed wiping client service rules for group %s: %s", group_id, e)
            return 0

    def clear_client_service_exceptions_for_group(self, group_id, service_ids=None):
        """A newly enabled group block wipes ALL client-level service rules on group members."""
        return self.wipe_all_client_service_rules_for_group(group_id)

    def evaluate_policy_schedules(self):
        """Background-only evaluation; atomically republishes compiled service rules and override activity."""
        now = time.time()
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_temporary_bypasses_schema(sconn)
                    ensure_timed_service_policies_schema(sconn)
                    sconn.execute("DELETE FROM temporary_bypasses WHERE duration_mode='timer' AND expires_at IS NOT NULL AND expires_at<=?", (now,))
                    sconn.execute("DELETE FROM timed_service_policies WHERE duration_mode='timer' AND expires_at IS NOT NULL AND expires_at<=?", (now,))
                    if self.client_manager is not None:
                        with self.client_manager._lock:
                            group_rows = sorted((int(gid), str(sid)) for gid, ids in self.client_manager.group_blocked_services.items() for sid in ids)
                            client_rows = sorted((str(key).lower(), str(sid)) for key, ids in self.client_manager.client_blocked_services.items()
                                                 if key in self.client_manager.by_mac for sid in ids)
                        rows_sig = (tuple(group_rows), tuple(client_rows))
                        if rows_sig != self._last_synced_service_rows_sig:
                            sconn.executemany("INSERT OR IGNORE INTO timed_service_policies (scope_type,scope_id,service_id,blocked,duration_mode) VALUES ('group',?,?,1,'permanent')", group_rows)
                            sconn.executemany("INSERT OR IGNORE INTO timed_service_policies (scope_type,scope_id,service_id,blocked,duration_mode) VALUES ('client',?,?,1,'permanent')", client_rows)
                            self._last_synced_service_rows_sig = rows_sig
                    overrides = sconn.execute("SELECT id,duration_mode,expires_at,schedule_start_min,schedule_end_min,schedule_days,timezone FROM temporary_bypasses").fetchall()
                    service_rows = sconn.execute("SELECT scope_type,scope_id,service_id,blocked,duration_mode,expires_at,schedule_start_min,schedule_end_min,schedule_days,timezone FROM timed_service_policies").fetchall()
            changed = False
            with self.bypass_lock:
                override_map = {int(r["id"]): r for r in overrides}
                for entry in self.active_bypasses:
                    row = override_map.get(int(entry["id"]))
                    if row:
                        active = self._schedule_rule_active(row["duration_mode"], row["schedule_start_min"], row["schedule_end_min"], row["schedule_days"], row["timezone"], row["expires_at"], now)
                        if entry.get("schedule_active") != active:
                            entry["schedule_active"] = active
                            changed = True
            group_overrides, client_overrides = {}, {}
            for row in service_rows:
                active = self._schedule_rule_active(row["duration_mode"], row["schedule_start_min"], row["schedule_end_min"], row["schedule_days"], row["timezone"], row["expires_at"], now)
                if active:
                    target = group_overrides if row["scope_type"] == "group" else client_overrides
                    key = int(row["scope_id"]) if row["scope_type"] == "group" else str(row["scope_id"]).lower()
                    target.setdefault(key, {})[row["service_id"]] = bool(row["blocked"])
            signature = (repr(sorted((k, sorted(v.items())) for k, v in group_overrides.items())),
                         repr(sorted((k, sorted(v.items())) for k, v in client_overrides.items())))
            if signature != self._last_service_schedule_signature and self.client_manager is not None:
                self.client_manager.set_timed_service_overlays(group_overrides, client_overrides)
                self._last_service_schedule_signature = signature
                changed = True
            return changed
        except Exception as e:
            logger.error("Policy schedule evaluation failed: %s", e)
            return False

    # ---- 4. Hot-Path Query Policy Evaluator ----
    def evaluate_query_policy(
        self,
        norm_ip,
        domain,
        qtype,
        active_group_ids,
        group_names_by_id,
        ai_enabled,
        get_cached_verdict_fn,
        ai_blocklist_group_ids=None,
    ):
        """
        Evaluates all in-memory security & filtering policies in strict precedence order:
          1. Emergency Auto-Quarantine, then the new-device hold
          2. Active Client / Group Policy Override
          3. Explicit Custom Allow Rules (user-created only)
          4. Shannon Entropy DNS Tunneling & Exfiltration Guard (+ Auto-Isolate);
             built-in protected domains are exempt
          5. Active 'Block All Access' Override or Group DNS Lock
          6. Multi-VLAN / Subnet Aware Policy Mapping (bypass, telemetry block, audit_only)
          7. Explicit Custom Block Rules
          8. Per-Client, then Per-Group Blocked Services
             Built-in protected domains are then forwarded, so the feed, Strict VLAN,
             and AI steps below never block them (subnet telemetry also exempts them)
          9. Static Shield Blocklist (`BlocklistManager` in-memory set)
         10. Multi-VLAN `strict_block` Unknown Domain Gate
         11. Cached AI Verdicts
        Returns `(decision, action, category, blocklist_label)` where `decision` is
        `'forward'`, `'sinkhole'`, or `'refuse'`.
        """
        # Single-pass active override evaluation (Emergency Auto-Quarantine, Bypass, Block All)
        emergency_override, active_bypass, active_block_all = self._classify_active_overrides_fast(
            norm_ip, active_group_ids
        )
        if emergency_override is not None:
            return "sinkhole", "block_killswitch", "Emergency Auto-Quarantine", "AUTO-QUARANTINE"

        # A held device gets no answers, whatever bypasses or allow rules would otherwise apply.
        if self.client_manager is not None:
            hold = self.client_manager.hold_status_for_ip(norm_ip)
            if hold == "held":
                return "sinkhole", "block_static", "New Device Hold", "Held: waiting for approval"
            if hold == "unidentified":
                # Refused rather than sinkholed, so nothing is cached while the device is identified.
                return "refuse", "block_static", "New Device Hold", "Held: identifying device"

        if active_bypass is not None:
            b_reason = active_bypass.get("reason") or active_bypass.get("target_label") or "Temp Bypass"
            return "forward", "allow", f"Bypass ({b_reason})", "-"

        # 2. Explicit Custom Allow Rules (override DNS Lock, Tunneling Guard, & Subnet Policies)
        # Built-in protected domains are deliberately excluded here: locks, service
        # blocks, and custom blocks chosen by the user must still apply to them.
        is_allowed_custom, _ = self.guards.match_custom_allow_only(
            domain,
            active_group_ids=active_group_ids,
            group_names_by_id=group_names_by_id,
            include_builtin=False,
        )
        if is_allowed_custom:
            return "forward", "guard", "Protected", "-"

        # 3. Shannon Entropy DNS Data Exfiltration & Tunneling Guard
        if (
            self.tunneling_detector is not None
            and self.tunneling_detector.enterprise_manager is not None
            and self.tunneling_detector.enterprise_manager.config.get("tunneling_enabled", False)
            and not self.guards.is_builtin_protected(domain)
        ):
            tun_hit = self.tunneling_detector.inspect_query(norm_ip, domain, qtype=qtype)
            if tun_hit is not None:
                ent_val = tun_hit.get("entropy", 0.0)
                sub_len = tun_hit.get("sub_length", 0)
                if tun_hit.get("isolated") and tun_hit.get("is_new_alert"):
                    try:
                        self.create_temporary_bypass(
                            client_ip=norm_ip,
                            duration="60m",
                            reason=f"Auto-Isolated: DNS Tunneling (H={ent_val:.2f}, Len={sub_len})",
                            override_type="block_all",
                        )
                    except Exception as e:
                        logger.debug("Auto-isolate override creation skipped: %s", e)

                bl_label = (
                    f"Tunneling Guard (Auto-Isolated H={ent_val:.2f})"
                    if tun_hit.get("isolated")
                    else f"Tunneling Guard (H={ent_val:.2f})"
                )
                return "sinkhole", "block_static", "DNS Tunneling", bl_label

        # 4. Active 'Block All Access' Override or Group DNS Lock
        if active_block_all is not None:
            t_lbl = active_block_all.get("target_label") or norm_ip
            return "sinkhole", "block_static", "DNS Lock", f"Blocked (Block All: {t_lbl})"

        if self.client_manager is not None:
            ks_active, ks_group_name = self.client_manager.check_killswitch_for_groups(active_group_ids)
            if ks_active:
                return "sinkhole", "block_static", "DNS Lock", f"Blocked (DNS Lock: {ks_group_name})"

        # 5. Multi-VLAN / Subnet Aware Policy Mapping (Longest-Prefix CIDR Match)
        subnet_pol = self.subnet_policy_engine.match_ip(norm_ip) if self.subnet_policy_engine is not None else None
        subnet_mode = subnet_pol.get("policy_mode", "standard") if subnet_pol else "standard"
        subnet_label = subnet_pol.get("label", "") if subnet_pol else ""
        subnet_block_tel = bool(subnet_pol.get("block_telemetry", False)) if subnet_pol else False
        audit_only = (subnet_mode == "audit_only")

        if subnet_pol is not None and subnet_mode == "bypass":
            return "forward", "allow", f"VLAN Bypass ([{subnet_label}])", "-"

        if subnet_pol is not None and (subnet_block_tel or subnet_mode == "strict_block"):
            if self.subnet_policy_engine.is_iot_or_device_telemetry(domain) and not self.guards.is_protected(domain):
                if audit_only:
                    return "forward", "allow", f"Audit [{subnet_label}]: Telemetry", f"Audit ({subnet_label})"
                return "sinkhole", "block_static", "IoT/Device Telemetry", f"Subnet Telemetry Block ([{subnet_label}])"

        # 6. Explicit Custom Deny / Block Rules
        is_blocked_custom, block_source = self.guards.match_custom_block_only(
            domain,
            active_group_ids=active_group_ids,
            group_names_by_id=group_names_by_id,
        )
        if is_blocked_custom:
            if audit_only:
                return "forward", "allow", f"Audit [{subnet_label}]: Custom Block", f"Audit ({subnet_label})"
            return "sinkhole", "block_static", "Custom Block", block_source or "Custom Domain Rule"

        # 7. Per-Group & Per-Client Blocked Services
        if self.client_manager is not None:
            svc_name, svc_scope = self.client_manager.match_blocked_service(domain, norm_ip, active_group_ids)
            if svc_name:
                if audit_only:
                    return "forward", "allow", f"Audit [{subnet_label}]: Service ({svc_name})", f"Audit ({subnet_label})"
                reason_str = (
                    f"Blocked (Client Service: {svc_name})"
                    if svc_scope == "Client"
                    else f"Blocked (Service: {svc_name})"
                )
                return "sinkhole", "block_static", f"Service ({svc_name})", reason_str

        # Built-in protection: automated filtering (feeds, Strict VLAN, AI) never blocks these.
        if self.guards.is_builtin_protected(domain):
            return "forward", "guard", "Protected", "-"

        # 8. Static Shield Blocklist (`BlocklistManager` in-memory set)
        matched_source = self.blocklist_manager.get_block_source(domain, active_group_ids=active_group_ids)
        if matched_source is not None:
            if audit_only:
                return "forward", "allow", f"Audit [{subnet_label}]: Ad/Tracker", f"Audit ({matched_source})"
            return "sinkhole", "block_static", "Ad/Tracker", matched_source

        # 9. Multi-VLAN `strict_block` Unknown Domain Gate
        if subnet_pol is not None and subnet_mode == "strict_block":
            verdict_existing = get_cached_verdict_fn(domain) if callable(get_cached_verdict_fn) else None
            ai_scope_ids = {int(gid) for gid in (ai_blocklist_group_ids or [1]) if str(gid).lstrip("-").isdigit()}
            ai_verdict_applies = bool(
                verdict_existing
                and (1 in ai_scope_ids or ai_scope_ids.intersection(active_group_ids or set()))
            )
            is_known = (
                ai_verdict_applies
                or self.guards.is_protected(domain)
                or self.subnet_policy_engine.is_known_domain(domain)
            )
            if not is_known:
                bl_lbl = f"Strict VLAN [{subnet_label}] (Newly Observed Domain)"
                return "sinkhole", "block_static", f"Strict VLAN [{subnet_label}]", bl_lbl

        # 10. Cached AI Blocklist Verdicts
        ai_scope_ids = {int(gid) for gid in (ai_blocklist_group_ids or [1]) if str(gid).lstrip("-").isdigit()}
        ai_verdict_applies = 1 in ai_scope_ids or bool(ai_scope_ids.intersection(active_group_ids or set()))
        if ai_enabled and ai_verdict_applies and callable(get_cached_verdict_fn):
            verdict = get_cached_verdict_fn(domain)
            if verdict:
                category = verdict.get("category", "Unknown")
                rule_enabled = bool(verdict.get("enabled", 1))
                is_benign = category.lower() in ("safe", "allow", "benign", "legitimate")

                if rule_enabled and not is_benign:
                    if audit_only:
                        return "forward", "allow", f"Audit [{subnet_label}]: {category}", "Audit (AI Blocklist)"
                    return "sinkhole", "block_ai", category, "AI Blocklist"
                else:
                    if self.subnet_policy_engine is not None:
                        self.subnet_policy_engine.record_observed_domain(domain)
                    disp_cat = "legitimate" if not rule_enabled else category
                    if audit_only and subnet_label:
                        disp_cat = f"Audit [{subnet_label}]"
                    return "forward", "allow", disp_cat, "-"
        else:
            if self.subnet_policy_engine is not None:
                self.subnet_policy_engine.record_observed_domain(domain)
            cat_lbl = f"Audit [{subnet_label}]" if (audit_only and subnet_label) else None
            return "forward", "allow", cat_lbl, "-"

        # 11. Uncategorized Passthrough
        if self.subnet_policy_engine is not None:
            self.subnet_policy_engine.record_observed_domain(domain)
        cat_lbl = f"Audit [{subnet_label}]" if (audit_only and subnet_label) else None
        return "forward", "allow", cat_lbl, "-"
