import asyncio
import gzip
import json
import logging
import os
import re
import sqlite3
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import zlib
import uuid
from typing import NamedTuple
from concurrent.futures import ThreadPoolExecutor, as_completed
from contextlib import closing
from datetime import datetime
from core.enterprise import ensure_enterprise_schema
from core.outbound_safety import safe_urlopen, validate_http_url

logger = logging.getLogger("BastionShield")

# Built-in Curated Blocklist Catalog seeded into shield.db & cache.db on startup
CURATED_BLOCKLIST_CATALOG = [
    # ---- Ads & Trackers ----
    {
        "slug": "oisd_big",
        "name": "OISD Big",
        "category": "Ads & Trackers",
        "url": "https://big.oisd.nl/",
        "description": "Comprehensive ad, tracker, and telemetry protection engineered for minimal false positives.",
        "source_badge": "OISD.nl • Wildcard / Adblock",
        "maintainer": "OISD.nl",
        "default_enabled": 1,
    },
    {
        "slug": "adguard_dns",
        "name": "AdGuard DNS Filter",
        "category": "Ads & Trackers",
        "url": "https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt",
        "description": "AdGuard's flagship network-wide ad and tracker ruleset.",
        "source_badge": "AdGuard • Adblock Syntax",
        "maintainer": "AdGuard",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_multi_pro",
        "name": "HaGeZi Multi Pro",
        "category": "Ads & Trackers",
        "url": "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/pro.txt",
        "description": "Balanced, high-coverage multi-source ad, tracker, and metrics filter.",
        "source_badge": "HaGeZi • Adblock Syntax",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    # ---- Malware & Phishing ----
    {
        "slug": "hagezi_tif",
        "name": "HaGeZi Threat Intelligence Feeds",
        "category": "Malware & Phishing",
        "url": "https://gitlab.com/hagezi/mirror/-/raw/main/dns-blocklists/adblock/tif.txt",
        "description": "Active malware, phishing, scam, and command-and-control protection.",
        "source_badge": "HaGeZi TIF • Threat Intel",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "stevenblack_hosts",
        "name": "Steven Black Unified Hosts",
        "category": "Malware & Phishing",
        "url": "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
        "description": "Consolidated adware, malware, and tracking hosts file.",
        "source_badge": "StevenBlack • Hosts Syntax",
        "maintainer": "StevenBlack",
        "default_enabled": 0,
    },
    # ---- Parental & Distractions ----
    {
        "slug": "oisd_nsfw",
        "name": "OISD NSFW",
        "category": "Parental & Distractions",
        "url": "https://nsfw.oisd.nl/",
        "description": "Blocks adult, shock, and NSFW domains across the network.",
        "source_badge": "OISD.nl • Parental Shield",
        "maintainer": "OISD.nl",
        "default_enabled": 0,
    },
    # ---- Additional Malware & Phishing ----
    {
        "slug": "phishing_army",
        "name": "Phishing Army",
        "category": "Malware & Phishing",
        "url": "https://phishing.army/download/phishing-army-domains.txt",
        "description": "Focused, normalized feed of reported phishing domains.",
        "source_badge": "Phishing Army • DNS Domains",
        "maintainer": "Phishing Army",
        "default_enabled": 0,
    },
    # ---- Device-specific Native Tracker Feeds (opt-in) ----
    {
        "slug": "hagezi_native_amazon",
        "name": "HaGeZi Native Tracker — Amazon",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.amazon.txt",
        "description": "Device and service native tracking domains for Amazon products.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_apple",
        "name": "HaGeZi Native Tracker — Apple",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.apple.txt",
        "description": "Native tracking domains for Apple devices and services.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_huawei",
        "name": "HaGeZi Native Tracker — Huawei",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.huawei.txt",
        "description": "Native tracking domains for Huawei devices.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_windows",
        "name": "HaGeZi Native Tracker — Windows & Office",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.winoffice.txt",
        "description": "Native tracking domains for Windows, Office, and MSN services.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_samsung",
        "name": "HaGeZi Native Tracker — Samsung",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.samsung.txt",
        "description": "Native tracking domains for Samsung devices and services.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_tiktok",
        "name": "HaGeZi Native Tracker — TikTok",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.tiktok.txt",
        "description": "TikTok fingerprinting and native tracker domains.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_lgwebos",
        "name": "HaGeZi Native Tracker — LG webOS",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.lgwebos.txt",
        "description": "Native tracking domains for LG webOS televisions and devices.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_roku",
        "name": "HaGeZi Native Tracker — Roku",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.roku.txt",
        "description": "Native tracking domains for Roku devices and televisions.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_vivo",
        "name": "HaGeZi Native Tracker — Vivo",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.vivo.txt",
        "description": "Native tracking domains for Vivo devices.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_oppo_realme",
        "name": "HaGeZi Native Tracker — OPPO & Realme",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.oppo-realme.txt",
        "description": "Native tracking domains for OPPO and Realme devices.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
    {
        "slug": "hagezi_native_xiaomi",
        "name": "HaGeZi Native Tracker — Xiaomi",
        "category": "Device Telemetry",
        "url": "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/adblock/native.xiaomi.txt",
        "description": "Native tracking domains for Xiaomi devices.",
        "source_badge": "HaGeZi • Device Telemetry",
        "maintainer": "HaGeZi",
        "default_enabled": 0,
    },
]

CURATED_BY_URL = {item["url"].lower().rstrip("/"): item for item in CURATED_BLOCKLIST_CATALOG}

_IGNORED_HOSTS = {
    "localhost", "localhost.localdomain", "local", "broadcasthost",
    "ip6-localhost", "ip6-loopback", "ip6-localnet", "ip6-mcastprefix",
    "ip6-allnodes", "ip6-allrouters", "ip6-allhosts",
    "0.0.0.0", "127.0.0.1", "127.0.1.1", "255.255.255.255", "::1", "::", "fe80::1%lo0"
}

_ALLOWED_HOST_CHARS = set("abcdefghijklmnopqrstuvwxyz0123456789.-_")

_INIT_LOCK = threading.RLock()
_INITIALIZED_DB_PATHS = set()

_ASYNC_SYNC_LOCK = None
_SYNC_WORKER_MUTEX = threading.Lock()
_AUTO_UPDATE_SCHEDULER_LOCK = threading.Lock()
_AUTO_UPDATE_SCHEDULERS = set()
AUTO_UPDATE_INTERVAL_HOURS = (6, 12, 24, 48, 168)

_SHIELD_LOCK = threading.Lock()
_SHIELD_STATE = {
    "updating": False,
    "status": "ready",          # "ready" | "updating" | "healthy" | "warning" | "error"
    "status_label": "Ready",
    "status_detail": "",
    "current_source": "",
    "sources_done": 0,
    "sources_total": 0,
    "rules_parsed": 0,
    "previous_rules": None,
    "added_rules": None,
    "removed_rules": None,
    "unchanged_rules": None,
    "last_completed": None,
    "last_error": None,
    "warnings": [],
    "logs": [],
    "rerun_requested": False,
    "pending_changes": 0,
    "pending_feed_ids": set(),
    "pending_changes_by_feed": {},
    "pending_unattributed_changes": 0,
    "pending_added_feed_ids": set(),
}

# Ultra-fast In-Memory O(1) Lookup Cache:
# Uses a flat `set` (`domains_set`) for O(1) membership + lightweight per-feed sets (`feed_sets`)
# to resolve the exact feed name ONLY when a domain actually matches!
# This cuts RAM usage by 65% and eliminates the 2.3M-row SQLite B-Tree bottleneck.
_MEM_CACHE_LOCK = threading.RLock()


class _ShieldMemorySnapshot(NamedTuple):
    path: str
    loaded: bool
    domains_set: set
    feed_sets: tuple


_SHIELD_MEM_SNAPSHOT = _ShieldMemorySnapshot(None, False, set(), ())

_MAX_LOG_LINES = 250
FEED_CACHE_TTL_SEC = 86400.0  # 24 hours


def _get_async_sync_lock():
    global _ASYNC_SYNC_LOCK
    if _ASYNC_SYNC_LOCK is None:
        _ASYNC_SYNC_LOCK = asyncio.Lock()
    return _ASYNC_SYNC_LOCK


def _ts():
    return datetime.now().strftime("%H:%M:%S")


def _append_log(msg):
    line = f"[{_ts()}] {msg}"
    logger.info(msg)
    with _SHIELD_LOCK:
        _SHIELD_STATE["logs"].append(line)
        if len(_SHIELD_STATE["logs"]) > _MAX_LOG_LINES:
            _SHIELD_STATE["logs"] = _SHIELD_STATE["logs"][-_MAX_LOG_LINES:]


def _normalize_url_key(url):
    return (url or "").strip().lower().rstrip("/")


def _row_col(row, key, idx=0):
    """Safely extracts a column from either a `sqlite3.Row`/`dict` or a raw `tuple`."""
    if isinstance(row, (sqlite3.Row, dict)):
        return row[key]
    return row[idx]


def is_valid_domain_name(domain):
    """
    Ultra-fast C-level string validation for DNS hostnames (6x faster than regex on 2.5M lines).
    """
    if not domain or len(domain) > 253 or "." not in domain or domain in _IGNORED_HOSTS:
        return False
    if domain[0] in ".-" or domain[-1] in ".-" or ".." in domain:
        return False
    # Fast character set check
    if not set(domain).issubset(_ALLOWED_HOST_CHARS):
        return False
    tld = domain.rsplit(".", 1)[-1]
    if len(tld) < 2 or tld.isdigit():
        return False
    return True


def parse_blocklist_line(raw_line):
    """
    Universal Multi-Format DNS Blocklist Line Parser (Optimized for 2.5M+ lines on Raspberry Pi):
      1. Adblock / AdGuard DNS syntax: `||example.com^`, `||*.example.com^$important`
      2. Hosts file syntax: `0.0.0.0 example.com`, `127.0.0.1 example.com`
      3. Plain / Wildcard domain syntax: `example.com`, `*.example.com`
    """
    if not raw_line:
        return None
    line = raw_line.strip()
    if not line:
        return None

    c0 = line[0]
    if c0 in "#!;[/":
        return None
    if line.startswith("@@") or "##" in line or "#@#" in line or "#?#" in line:
        return None

    if "#" in line:
        line = line.split("#", 1)[0].strip()
        if not line:
            return None

    if line.startswith("||"):
        body = line[2:]
        if "$" in body:
            body, mod_str = body.split("$", 1)
            mod_lower = mod_str.lower()
            for unsupported_mod in ("badfilter", "dnsrewrite", "dnstype", "redirect", "cname", "denyallow", "client"):
                if unsupported_mod in mod_lower:
                    return None
        if "^" in body:
            before_caret, after_caret = body.split("^", 1)
            if after_caret and after_caret != "/":
                return None
            body = before_caret

        if "/" in body or ":" in body or "?" in body:
            return None

        cand = body.lower().strip().rstrip(".")
        if cand.startswith("*."):
            cand = cand[2:]
        elif cand.startswith("."):
            cand = cand[1:]

        if "*" in cand:
            return None
        return cand if is_valid_domain_name(cand) else None

    if "!" in line:
        line = line.split("!", 1)[0].strip()
        if not line:
            return None

    if "$" in line:
        base_part, mod_part = line.split("$", 1)
        mod_lower = mod_part.lower()
        for unsupported_mod in ("badfilter", "dnsrewrite", "dnstype", "redirect", "cname", "denyallow", "client"):
            if unsupported_mod in mod_lower:
                return None
        line = base_part.rstrip("^").strip()

    parts = line.split()
    if not parts:
        return None

    if len(parts) >= 2:
        first = parts[0]
        if first in ("0.0.0.0", "127.0.0.1", "127.0.1.1", "::", "::1", "0.0.0.0:0"):
            cand = parts[1].lower().strip().rstrip(".")
            if cand.startswith("*."):
                cand = cand[2:]
            return cand if is_valid_domain_name(cand) else None
        return None

    cand = parts[0].lower().strip().rstrip("^").rstrip(".")
    if cand.startswith("*."):
        cand = cand[2:]
    elif cand.startswith("."):
        cand = cand[1:]

    if "*" in cand or "/" in cand or ":" in cand:
        return None

    return cand if is_valid_domain_name(cand) else None


def derive_name_from_url(url):
    """Derives a clean, short human-readable label from a blocklist URL."""
    norm_u = _normalize_url_key(url)
    if norm_u in CURATED_BY_URL:
        return CURATED_BY_URL[norm_u]["name"]
    try:
        parsed = urllib.parse.urlparse(url)
        host = (parsed.netloc or "").lower()
        path = parsed.path or ""
        full = f"{host}{path}".lower()

        known_patterns = [
            (r"stevenblack", "Steven Black Unified Hosts"),
            (r"nsfw\.oisd|oisd.*nsfw", "OISD NSFW"),
            (r"oisd.*big|big\.oisd", "OISD Big"),
            (r"oisd.*small|small\.oisd", "OISD Small"),
            (r"oisd", "OISD"),
            (r"hagezi.*tif|tif.*hagezi", "HaGeZi Threat Intelligence Feeds"),
            (r"hagezi.*pro\.plus|pro\.plus.*hagezi", "HaGeZi Pro++"),
            (r"hagezi.*pro|pro.*hagezi", "HaGeZi Multi Pro"),
            (r"hagezi.*ultimate|ultimate.*hagezi", "HaGeZi Ultimate"),
            (r"hagezi.*multi|multi.*hagezi", "HaGeZi Multi"),
            (r"hagezi", "HaGeZi"),
            (r"firebog", "Firebog"),
            (r"adguard", "AdGuard DNS Filter"),
            (r"easylist", "EasyList"),
            (r"easyprivacy", "EasyPrivacy"),
            (r"peter.*lowe|yoyo\.org", "Peter Lowe"),
            (r"urlhaus", "URLhaus"),
            (r"phishing.*army", "Phishing Army"),
            (r"energized", "Energized"),
            (r"1hosts.*pro", "1Hosts Pro"),
            (r"1hosts", "1Hosts"),
        ]
        for pat, label in known_patterns:
            if re.search(pat, full):
                return label

        segments = [
            s for s in path.split("/")
            if s and s.lower() not in ("raw", "master", "main", "hosts", "domains", "lists", "dns", "adblock")
        ]
        if segments:
            leaf = re.sub(r"\.(txt|list|hosts|conf|adblock|gz)$", "", segments[-1], flags=re.I)
            leaf = re.sub(r"[-_]+", " ", leaf).strip()
            if leaf and leaf.lower() not in ("hosts", "domains", "blocklist", "blacklist", "list", "filter"):
                return leaf.title()[:32]

        clean_host = re.sub(r"^(www\.|raw\.|cdn\.|lists\.|mirror\.)", "", host)
        base = clean_host.split(".")[0] if clean_host else "Blocklist"
        return base.replace("-", " ").replace("_", " ").title()[:32]
    except Exception:
        return "Custom Blocklist"


def extract_title_from_lines(header_lines):
    """Scans the top ~30 lines of a blocklist for metadata headers like '# Title:' or '! Title:'."""
    title_re = re.compile(r"^\s*[#!;/]+\s*(?:title|name|list(?:\s+name)?)\s*:\s*(.+)$", re.I)
    for raw in header_lines[:30]:
        m = title_re.match(raw)
        if m:
            title = m.group(1).strip()
            title = re.sub(r"https?://\S+", "", title)
            title = re.sub(r"\s*[\(\[].*?[\)\]]", "", title)
            title = re.sub(r"\s*[-–|]\s*(?:hosts|blocklist|domain\s+list|updated.*|v?\d+\.\d+.*)$", "", title, flags=re.I)
            title = re.sub(r"\s+", " ", title).strip(" -–|:;,.")
            if 2 <= len(title) <= 42:
                return title
            elif len(title) > 42:
                return title[:39].rstrip() + "…"
    return None


def ensure_temporary_bypasses_schema(sconn):
    sconn.row_factory = sqlite3.Row
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS temporary_bypasses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            override_type TEXT DEFAULT 'bypass',
            client_ip TEXT DEFAULT '',
            group_id INTEGER DEFAULT NULL,
            target_label TEXT DEFAULT '',
            expires_at REAL DEFAULT NULL,
            reason TEXT DEFAULT '',
            duration_mode TEXT NOT NULL DEFAULT 'permanent',
            schedule_start_min INTEGER DEFAULT NULL,
            schedule_end_min INTEGER DEFAULT NULL,
            schedule_days TEXT DEFAULT '',
            timezone TEXT DEFAULT '',
            client_macs TEXT DEFAULT ''
        )
    """)
    info = sconn.execute("PRAGMA table_info(temporary_bypasses)").fetchall()
    cols = {str(_row_col(r, "name", 1)).lower(): r for r in info}

    if "override_type" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN override_type TEXT DEFAULT 'bypass'")
    if "client_ip" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN client_ip TEXT DEFAULT ''")
    if "group_id" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN group_id INTEGER DEFAULT NULL")
    if "target_label" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN target_label TEXT DEFAULT ''")
    if "expires_at" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN expires_at REAL DEFAULT NULL")
    if "reason" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN reason TEXT DEFAULT ''")
    if "duration_mode" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN duration_mode TEXT NOT NULL DEFAULT 'permanent'")
        sconn.execute("UPDATE temporary_bypasses SET duration_mode = CASE WHEN expires_at IS NULL THEN 'permanent' ELSE 'timer' END")
    if "schedule_start_min" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN schedule_start_min INTEGER DEFAULT NULL")
    if "schedule_end_min" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN schedule_end_min INTEGER DEFAULT NULL")
    if "schedule_days" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN schedule_days TEXT DEFAULT ''")
    if "timezone" not in cols:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN timezone TEXT DEFAULT ''")

    exp_col = cols.get("expires_at")
    if exp_col and int(_row_col(exp_col, "notnull", 3) or 0) == 1:
        rows = sconn.execute(
            "SELECT id, COALESCE(override_type, 'bypass') AS override_type, "
            "COALESCE(client_ip, '') AS client_ip, group_id, "
            "COALESCE(target_label, '') AS target_label, expires_at, COALESCE(reason, '') AS reason "
            "FROM temporary_bypasses"
        ).fetchall()
        sconn.executescript("""
            CREATE TABLE IF NOT EXISTS temporary_bypasses_v2 (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                override_type TEXT DEFAULT 'bypass',
                client_ip TEXT DEFAULT '',
                group_id INTEGER DEFAULT NULL,
                target_label TEXT DEFAULT '',
                expires_at REAL DEFAULT NULL,
                reason TEXT DEFAULT ''
            );
            DELETE FROM temporary_bypasses_v2;
        """)
        if rows:
            sconn.executemany(
                "INSERT INTO temporary_bypasses_v2 (id, override_type, client_ip, group_id, target_label, expires_at, reason) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                [
                    (
                        _row_col(r, "id", 0),
                        _row_col(r, "override_type", 1) or "bypass",
                        _row_col(r, "client_ip", 2) or "",
                        _row_col(r, "group_id", 3),
                        _row_col(r, "target_label", 4) or "",
                        _row_col(r, "expires_at", 5),
                        _row_col(r, "reason", 6) or "",
                    )
                    for r in rows
                ]
            )
        sconn.executescript("""
            DROP TABLE temporary_bypasses;
            ALTER TABLE temporary_bypasses_v2 RENAME TO temporary_bypasses;
        """)

    info = sconn.execute("PRAGMA table_info(temporary_bypasses)").fetchall()
    if "client_macs" not in {str(_row_col(r, "name", 1)).lower() for r in info}:
        sconn.execute("ALTER TABLE temporary_bypasses ADD COLUMN client_macs TEXT DEFAULT ''")


def ensure_timed_service_policies_schema(sconn):
    sconn.row_factory = sqlite3.Row
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS timed_service_policies (
            scope_type TEXT NOT NULL,
            scope_id TEXT NOT NULL,
            service_id TEXT NOT NULL,
            blocked INTEGER NOT NULL DEFAULT 1,
            duration_mode TEXT NOT NULL DEFAULT 'permanent',
            expires_at REAL DEFAULT NULL,
            schedule_start_min INTEGER DEFAULT NULL,
            schedule_end_min INTEGER DEFAULT NULL,
            schedule_days TEXT DEFAULT '',
            timezone TEXT DEFAULT '',
            PRIMARY KEY (scope_type, scope_id, service_id)
        )
    """)
    columns = {
        str(_row_col(row, "name", 1)).lower()
        for row in sconn.execute("PRAGMA table_info(timed_service_policies)").fetchall()
    }
    if "blocked" not in columns:
        sconn.execute("ALTER TABLE timed_service_policies ADD COLUMN blocked INTEGER NOT NULL DEFAULT 1")
    if "duration_mode" not in columns:
        sconn.execute("ALTER TABLE timed_service_policies ADD COLUMN duration_mode TEXT NOT NULL DEFAULT 'permanent'")
        if "expires_at" in columns:
            sconn.execute("UPDATE timed_service_policies SET duration_mode = CASE WHEN expires_at IS NULL THEN 'permanent' ELSE 'timer' END")
    for col_name, col_def in (
        ("expires_at", "REAL DEFAULT NULL"),
        ("schedule_start_min", "INTEGER DEFAULT NULL"),
        ("schedule_end_min", "INTEGER DEFAULT NULL"),
        ("schedule_days", "TEXT DEFAULT ''"),
        ("timezone", "TEXT DEFAULT ''"),
    ):
        if col_name not in columns:
            sconn.execute(f"ALTER TABLE timed_service_policies ADD COLUMN {col_name} {col_def}")
    sconn.execute("CREATE INDEX IF NOT EXISTS idx_timed_service_expiry ON timed_service_policies(expires_at)")


def ensure_client_blocked_services_schema(sconn):
    sconn.row_factory = sqlite3.Row
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS client_blocked_services (
            client_key TEXT NOT NULL,
            service_id TEXT NOT NULL,
            PRIMARY KEY (client_key, service_id)
        )
    """)
    sconn.execute("CREATE INDEX IF NOT EXISTS idx_cbs_client_key ON client_blocked_services(client_key)")


def ensure_upstream_geo_cache_schema(sconn):
    sconn.row_factory = sqlite3.Row
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS upstream_geo_cache (
            ip TEXT PRIMARY KEY,
            target_key TEXT DEFAULT '',
            resolved_ip TEXT DEFAULT '',
            country_code TEXT DEFAULT '',
            country_name TEXT DEFAULT '',
            org TEXT DEFAULT '',
            is_anycast INTEGER DEFAULT 0,
            verified_at REAL DEFAULT 0
        )
    """)
    cols = {
        str(_row_col(r, "name", 1)).lower()
        for r in sconn.execute("PRAGMA table_info(upstream_geo_cache)").fetchall()
    }
    for col_name, col_def in [
        ("ip", "TEXT DEFAULT ''"),
        ("target_key", "TEXT DEFAULT ''"),
        ("resolved_ip", "TEXT DEFAULT ''"),
        ("country_code", "TEXT DEFAULT ''"),
        ("country_name", "TEXT DEFAULT ''"),
        ("org", "TEXT DEFAULT ''"),
        ("is_anycast", "INTEGER DEFAULT 0"),
        ("verified_at", "REAL DEFAULT 0"),
    ]:
        if col_name not in cols:
            sconn.execute(f"ALTER TABLE upstream_geo_cache ADD COLUMN {col_name} {col_def}")


class BlocklistManager:
    def __init__(self, db_path="data/cache.db", shield_db_path=None):
        self.db_path = os.path.abspath(db_path)
        db_dir = os.path.dirname(self.db_path)
        self.shield_db_path = os.path.abspath(shield_db_path or os.path.join(db_dir, "shield.db"))
        self.legacy_gravity_db_path = os.path.join(db_dir, "gravity.db")
        base_root = os.path.dirname(db_dir) if os.path.basename(db_dir) == "data" else db_dir
        self.feed_cache_dir = os.path.join(base_root, "cache", "feeds")
        self.legacy_active_feed_cache_dir = os.path.join(self.feed_cache_dir, "active_snapshots")
        self.active_feed_cache_dir = os.path.join(db_dir, "active_feed_snapshots")
        self._active_cache_generation = None
        os.makedirs(self.feed_cache_dir, exist_ok=True)

        with _INIT_LOCK:
            init_key = (self.db_path, self.shield_db_path)
            if init_key not in _INITIALIZED_DB_PATHS:
                self._migrate_legacy_gravity_db()
                self._init_db()
                _INITIALIZED_DB_PATHS.add(init_key)

        self._migrate_active_feed_cache()
        self._ensure_mem_cache()
        self._reconcile_staged_group_changes()
        self._start_auto_update_scheduler()

    def _set_dns_settings(self, values):
        with closing(self._get_shield_conn()) as conn:
            with conn:
                conn.executemany(
                    "INSERT INTO dns_settings(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                    [(str(key), str(value)) for key, value in values.items()],
                )

    def get_auto_update_config(self):
        keys = (
            "blocklist_auto_update_enabled",
            "blocklist_auto_update_interval_hours",
            "blocklist_last_update_at",
            "blocklist_auto_update_next_at",
        )
        try:
            with closing(self._get_shield_conn()) as conn:
                rows = conn.execute(
                    "SELECT key,value FROM dns_settings WHERE key IN (?,?,?,?)", keys
                ).fetchall()
            settings = {str(row[0]): row[1] for row in rows}
        except Exception as exc:
            logger.warning("Could not read blocklist auto-update settings: %s", exc)
            settings = {}
        enabled = str(settings.get(keys[0], "0")).lower() in ("1", "true", "yes", "on")
        try:
            interval = int(settings.get(keys[1], "24"))
        except (TypeError, ValueError):
            interval = 24
        if interval not in AUTO_UPDATE_INTERVAL_HOURS:
            interval = 24
        try:
            last_update = float(settings.get(keys[2], "0") or 0) or None
        except (TypeError, ValueError):
            last_update = None
        try:
            next_check = float(settings.get(keys[3], "0") or 0) or None
        except (TypeError, ValueError):
            next_check = None
        if last_update is None:
            with _SHIELD_LOCK:
                last_update = _SHIELD_STATE.get("last_completed")
        return {
            "enabled": enabled,
            "interval_hours": interval,
            "interval_options": list(AUTO_UPDATE_INTERVAL_HOURS),
            "last_update_at": last_update,
            "next_check_at": next_check if enabled else None,
        }

    def configure_auto_update(self, enabled, interval_hours):
        try:
            interval = int(interval_hours)
        except (TypeError, ValueError):
            raise ValueError("Choose a valid update interval")
        if interval not in AUTO_UPDATE_INTERVAL_HOURS:
            raise ValueError("Choose a valid update interval")
        is_enabled = enabled if isinstance(enabled, bool) else str(enabled).lower() in ("1", "true", "yes", "on")
        now = time.time()
        self._set_dns_settings({
            "blocklist_auto_update_enabled": "1" if is_enabled else "0",
            "blocklist_auto_update_interval_hours": str(interval),
            "blocklist_auto_update_next_at": str(now + interval * 3600 if is_enabled else 0),
        })
        return self.get_auto_update_config()

    def _start_auto_update_scheduler(self):
        scheduler_key = self.shield_db_path
        with _AUTO_UPDATE_SCHEDULER_LOCK:
            if scheduler_key in _AUTO_UPDATE_SCHEDULERS:
                return
            _AUTO_UPDATE_SCHEDULERS.add(scheduler_key)
        threading.Thread(target=self._auto_update_scheduler_loop, name="BastionBlocklistAutoUpdate", daemon=True).start()

    def _auto_update_scheduler_loop(self):
        while True:
            try:
                config = self.get_auto_update_config()
                if config["enabled"] and config["next_check_at"] and time.time() >= config["next_check_at"]:
                    # Re-read immediately before starting so a just-disabled schedule is respected.
                    config = self.get_auto_update_config()
                    if config["enabled"] and config["next_check_at"] and time.time() >= config["next_check_at"]:
                        status = self.get_update_status()
                        if status.get("pending_changes", 0):
                            # Keep staged edits/deletions behind the user's explicit Sync Shield action.
                            started = False
                            delay_hours = config["interval_hours"]
                            _append_log("Automatic blocklist check deferred: staged changes are waiting for manual Sync Shield.")
                        else:
                            started, _status = self.start_background_update(force_refresh=True, queue_if_running=False)
                            delay_hours = config["interval_hours"] if started else min(config["interval_hours"], 1 / 12)
                        self._set_dns_settings({"blocklist_auto_update_next_at": str(time.time() + delay_hours * 3600)})
            except Exception as exc:
                logger.error("Blocklist auto-update scheduler error: %s", exc)
            time.sleep(30)

    def _migrate_legacy_gravity_db(self):
        if not os.path.exists(self.legacy_gravity_db_path):
            return

        shield_exists = os.path.exists(self.shield_db_path) and os.path.getsize(self.shield_db_path) > 0
        if not shield_exists:
            try:
                os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
                try:
                    with closing(sqlite3.connect(self.legacy_gravity_db_path, timeout=15.0)) as lconn:
                        lconn.row_factory = sqlite3.Row
                        lconn.execute("PRAGMA wal_checkpoint(TRUNCATE);")
                except Exception:
                    pass

                os.replace(self.legacy_gravity_db_path, self.shield_db_path)
                for suffix in ("-wal", "-shm"):
                    old_side = self.legacy_gravity_db_path + suffix
                    if os.path.exists(old_side):
                        try:
                            os.remove(old_side)
                        except OSError:
                            pass
                _append_log("Migrated legacy gravity.db -> shield.db seamlessly.")
            except Exception as e:
                logger.error("Failed migrating legacy gravity.db to shield.db: %s", e)

    def _get_conn(self):
        """Connection to runtime metadata DB (data/cache.db)."""
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _get_shield_conn(self):
        """Connection to dedicated Shield blocklist, settings & overrides DB (data/shield.db)."""
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        conn = sqlite3.connect(self.shield_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    @staticmethod
    def _ensure_table_columns(conn, table_name, required_migrations):
        conn.row_factory = sqlite3.Row
        existing_cols = {
            str(_row_col(row, "name", 1)).lower()
            for row in conn.execute(f"PRAGMA table_info({table_name})").fetchall()
        }
        for col_name, col_def in required_migrations:
            if col_name.lower() not in existing_cols:
                conn.execute(f"ALTER TABLE {table_name} ADD COLUMN {col_name} {col_def}")

    def _init_db(self):
        feed_column_migrations = [
            ("name", "TEXT NOT NULL DEFAULT ''"),
            ("url", "TEXT NOT NULL DEFAULT ''"),
            ("enabled", "INTEGER DEFAULT 1"),
            ("category", "TEXT DEFAULT 'Custom'"),
            ("description", "TEXT DEFAULT ''"),
            ("source_badge", "TEXT DEFAULT 'Custom Feed'"),
            ("is_builtin", "INTEGER DEFAULT 0"),
            ("rule_count", "INTEGER DEFAULT 0"),
            ("domain_count", "INTEGER DEFAULT 0"),
            ("last_updated", "REAL DEFAULT 0"),
            ("last_synced_at", "REAL DEFAULT 0"),
            ("last_error", "TEXT DEFAULT ''"),
        ]

        all_sources = []
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS blocklist_sources (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            name TEXT NOT NULL DEFAULT '',
                            url TEXT NOT NULL,
                            enabled INTEGER DEFAULT 1,
                            category TEXT DEFAULT 'Custom',
                            description TEXT DEFAULT '',
                            source_badge TEXT DEFAULT 'Custom Feed',
                            is_builtin INTEGER DEFAULT 0,
                            rule_count INTEGER DEFAULT 0,
                            domain_count INTEGER DEFAULT 0,
                            last_updated REAL DEFAULT 0,
                            last_synced_at REAL DEFAULT 0,
                            last_error TEXT DEFAULT ''
                        )
                    """)

                    self._ensure_table_columns(conn, "blocklist_sources", feed_column_migrations)
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS blocklist_source_groups (
                            source_id INTEGER NOT NULL,
                            group_id INTEGER NOT NULL,
                            PRIMARY KEY (source_id, group_id)
                        )
                    """)
                    # Idempotent migration: existing and newly discovered feeds retain
                    # the historical global scope until explicitly changed by an admin.
                    conn.execute("""
                        INSERT OR IGNORE INTO blocklist_source_groups (source_id, group_id)
                        SELECT s.id, 1 FROM blocklist_sources AS s
                        WHERE NOT EXISTS (
                            SELECT 1 FROM blocklist_source_groups AS g WHERE g.source_id = s.id
                        )
                    """)

                    existing_cols = {
                        str(_row_col(row, "name", 1)).lower()
                        for row in conn.execute("PRAGMA table_info(blocklist_sources)").fetchall()
                    }
                    if "rules" in existing_cols:
                        conn.execute("UPDATE blocklist_sources SET rule_count = COALESCE(rules, 0) WHERE rule_count = 0")
                    elif "count" in existing_cols:
                        conn.execute("UPDATE blocklist_sources SET rule_count = COALESCE(count, 0) WHERE rule_count = 0")

                    if "updated_at" in existing_cols:
                        conn.execute("UPDATE blocklist_sources SET last_updated = COALESCE(updated_at, 0) WHERE last_updated = 0")

                    conn.execute("UPDATE blocklist_sources SET domain_count = COALESCE(rule_count, 0) WHERE COALESCE(domain_count, 0) = 0 AND COALESCE(rule_count, 0) > 0")
                    conn.execute("UPDATE blocklist_sources SET rule_count = COALESCE(domain_count, 0) WHERE COALESCE(rule_count, 0) = 0 AND COALESCE(domain_count, 0) > 0")
                    conn.execute("UPDATE blocklist_sources SET last_synced_at = COALESCE(last_updated, 0) WHERE COALESCE(last_synced_at, 0) = 0 AND COALESCE(last_updated, 0) > 0")

                    existing_rows = conn.execute("SELECT id, url, enabled FROM blocklist_sources").fetchall()
                    if not existing_rows:
                        for item in CURATED_BLOCKLIST_CATALOG:
                            conn.execute(
                                """
                                INSERT INTO blocklist_sources
                                (name, url, enabled, category, description, source_badge, is_builtin, rule_count, domain_count, last_updated, last_synced_at, last_error)
                                VALUES (?, ?, ?, ?, ?, ?, 1, 0, 0, 0, 0, '')
                                """,
                                (
                                    item["name"],
                                    item["url"],
                                    int(item["default_enabled"]),
                                    item["category"],
                                    item["description"],
                                    item["source_badge"],
                                )
                            )

                    all_sources = [dict(r) for r in conn.execute("SELECT * FROM blocklist_sources ORDER BY id ASC").fetchall()]
                    last_sync_row = conn.execute(
                        "SELECT MAX(COALESCE(last_synced_at, last_updated, 0)) FROM blocklist_sources"
                    ).fetchone()
                    if last_sync_row and last_sync_row[0] and float(last_sync_row[0]) > 0:
                        with _SHIELD_LOCK:
                            if _SHIELD_STATE["last_completed"] is None:
                                _SHIELD_STATE["last_completed"] = float(last_sync_row[0])
        except Exception as e:
            logger.error("Error initializing blocklist_sources in cache.db: %s", e)

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS dns_settings (
                            key TEXT PRIMARY KEY,
                            value TEXT
                        )
                    """)
                    ensure_temporary_bypasses_schema(sconn)
                    ensure_client_blocked_services_schema(sconn)
                    ensure_upstream_geo_cache_schema(sconn)
                    ensure_enterprise_schema(sconn)
                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS shield_feeds (
                            id INTEGER PRIMARY KEY,
                            name TEXT NOT NULL DEFAULT '',
                            url TEXT NOT NULL DEFAULT '',
                            enabled INTEGER DEFAULT 1,
                            category TEXT DEFAULT 'Custom',
                            description TEXT DEFAULT '',
                            source_badge TEXT DEFAULT 'Custom Feed',
                            is_builtin INTEGER DEFAULT 0,
                            rule_count INTEGER DEFAULT 0,
                            domain_count INTEGER DEFAULT 0,
                            last_updated REAL DEFAULT 0,
                            last_synced_at REAL DEFAULT 0,
                            last_error TEXT DEFAULT ''
                        )
                    """)
                    self._ensure_table_columns(sconn, "shield_feeds", feed_column_migrations)

                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS shield_active_feeds (
                            id INTEGER PRIMARY KEY,
                            name TEXT NOT NULL DEFAULT '',
                            url TEXT NOT NULL DEFAULT ''
                        )
                    """)
                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS shield_active_feed_groups (
                            source_id INTEGER NOT NULL,
                            group_id INTEGER NOT NULL,
                            PRIMARY KEY (source_id, group_id)
                        )
                    """)

                    active_initialized = sconn.execute(
                        "SELECT value FROM dns_settings WHERE key = 'blocklist_active_groups_initialized'"
                    ).fetchone()
                    if not active_initialized:
                        # The first snapshot mirrors the pre-feature global policy.
                        enabled_sources = [s for s in all_sources if int(s.get("enabled") or 0)]
                        sconn.executemany(
                            "INSERT OR REPLACE INTO shield_active_feeds (id, name, url) VALUES (?, ?, ?)",
                            [(int(s["id"]), s.get("name") or derive_name_from_url(s["url"]), s["url"])
                             for s in enabled_sources],
                        )
                        sconn.executemany(
                            "INSERT OR IGNORE INTO shield_active_feed_groups (source_id, group_id) VALUES (?, 1)",
                            [(int(s["id"]),) for s in enabled_sources],
                        )
                        sconn.execute(
                            "INSERT OR REPLACE INTO dns_settings (key, value) VALUES ('blocklist_active_groups_initialized', '1')"
                        )

                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS blocked_domains (
                            domain TEXT PRIMARY KEY,
                            source_id INTEGER,
                            source_name TEXT DEFAULT 'Blocklist'
                        )
                    """)
                    self._ensure_table_columns(
                        sconn,
                        "blocked_domains",
                        [
                            ("source_id", "INTEGER"),
                            ("source_name", "TEXT DEFAULT 'Blocklist'"),
                        ]
                    )

                    if all_sources:
                        sconn.execute("DELETE FROM shield_feeds")
                        sconn.executemany(
                            """
                            INSERT INTO shield_feeds
                            (id, name, url, enabled, category, description, source_badge, is_builtin, rule_count, domain_count, last_updated, last_synced_at, last_error)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    int(s["id"]),
                                    s.get("name") or derive_name_from_url(s["url"]),
                                    s["url"],
                                    int(s.get("enabled") or 0),
                                    s.get("category") or "Custom",
                                    s.get("description") or "",
                                    s.get("source_badge") or ("Curated Feed" if s.get("is_builtin") else "Custom Feed"),
                                    int(s.get("is_builtin") or 0),
                                    int(s.get("domain_count") or s.get("rule_count") or 0),
                                    int(s.get("domain_count") or s.get("rule_count") or 0),
                                    float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                    float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                    s.get("last_error") or "",
                                )
                                for s in all_sources
                            ]
                        )
        except Exception as e:
            logger.error("Error initializing shield.db tables: %s", e)

    def _sync_shield_feeds_table(self):
        try:
            with closing(self._get_conn()) as conn:
                all_sources = [dict(r) for r in conn.execute("SELECT * FROM blocklist_sources ORDER BY id ASC").fetchall()]
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS shield_feeds (
                            id INTEGER PRIMARY KEY,
                            name TEXT NOT NULL DEFAULT '',
                            url TEXT NOT NULL DEFAULT '',
                            enabled INTEGER DEFAULT 1,
                            category TEXT DEFAULT 'Custom',
                            description TEXT DEFAULT '',
                            source_badge TEXT DEFAULT 'Custom Feed',
                            is_builtin INTEGER DEFAULT 0,
                            rule_count INTEGER DEFAULT 0,
                            domain_count INTEGER DEFAULT 0,
                            last_updated REAL DEFAULT 0,
                            last_synced_at REAL DEFAULT 0,
                            last_error TEXT DEFAULT ''
                        )
                    """)
                    sconn.execute("DELETE FROM shield_feeds")
                    if all_sources:
                        sconn.executemany(
                            """
                            INSERT INTO shield_feeds
                            (id, name, url, enabled, category, description, source_badge, is_builtin, rule_count, domain_count, last_updated, last_synced_at, last_error)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                            """,
                            [
                                (
                                    int(s["id"]),
                                    s.get("name") or derive_name_from_url(s["url"]),
                                    s["url"],
                                    int(s.get("enabled") or 0),
                                    s.get("category") or "Custom",
                                    s.get("description") or "",
                                    s.get("source_badge") or ("Curated Feed" if s.get("is_builtin") else "Custom Feed"),
                                    int(s.get("is_builtin") or 0),
                                    int(s.get("domain_count") or s.get("rule_count") or 0),
                                    int(s.get("domain_count") or s.get("rule_count") or 0),
                                    float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                    float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                    s.get("last_error") or "",
                                )
                                for s in all_sources
                            ]
                        )
        except Exception as e:
            logger.debug("Could not mirror shield_feeds to shield.db: %s", e)

    def _ensure_mem_cache(self):
        global _SHIELD_MEM_SNAPSHOT
        snapshot = _SHIELD_MEM_SNAPSHOT
        if snapshot.loaded and snapshot.path == self.shield_db_path:
            return

        with _MEM_CACHE_LOCK:
            snapshot = _SHIELD_MEM_SNAPSHOT
            if snapshot.loaded and snapshot.path == self.shield_db_path:
                return
            try:
                master_set = set()
                feed_sets = []

                # Load the last successfully activated feed/group configuration. Staged
                # edits live in cache.db and must not become active after a restart.
                with closing(self._get_shield_conn()) as sconn:
                    generation_row = sconn.execute(
                        "SELECT value FROM dns_settings WHERE key = 'blocklist_active_generation'"
                    ).fetchone()
                    active_rows = sconn.execute(
                        "SELECT f.id, f.name, f.url, g.group_id "
                        "FROM shield_active_feeds AS f "
                        "LEFT JOIN shield_active_feed_groups AS g ON g.source_id = f.id "
                        "ORDER BY f.id ASC, g.group_id ASC"
                    ).fetchall()
                generation = str(generation_row[0]) if generation_row and generation_row[0] else None
                self._active_cache_generation = generation or "legacy"
                by_feed = {}
                for row in active_rows:
                    fid = int(row["id"])
                    item = by_feed.setdefault(fid, {"name": row["name"], "url": row["url"], "groups": set()})
                    if row["group_id"] is not None:
                        item["groups"].add(int(row["group_id"]))

                if generation is None:
                    # Seed an immutable first active cache snapshot from the existing
                    # per-feed cache before any new update can overwrite that cache.
                    os.makedirs(os.path.join(self.active_feed_cache_dir, "legacy"), exist_ok=True)
                    for fid, item in by_feed.items():
                        old_domains, old_meta = self._load_feed_cache(fid, expected_url=item["url"])
                        if old_domains is not None:
                            self._save_feed_cache(
                                fid, item["url"], item["name"], old_domains,
                                etag=(old_meta or {}).get("etag", ""),
                                last_modified=(old_meta or {}).get("last_modified", ""),
                                active=True, generation="legacy",
                            )
                    self._set_dns_settings({"blocklist_active_generation": "legacy"})

                whitelist_set = self._load_global_exact_whitelist_set()
                for fid, r in by_feed.items():
                    fname = (r["name"] or "").strip() or derive_name_from_url(r["url"])
                    groups = frozenset(r["groups"] or {1})
                    doms, meta = self._load_feed_cache(
                        fid, expected_url=r["url"], active=True, generation=self._active_cache_generation
                    )
                    if doms:
                        if whitelist_set:
                            doms = doms - whitelist_set
                        master_set.update(doms)
                        feed_sets.append((fname, groups, doms))

                # 2. Legacy fallback: if `cache/feeds/` had nothing yet, read any existing `blocked_domains` in `shield.db`
                if not master_set and os.path.exists(self.shield_db_path):
                    with closing(self._get_shield_conn()) as sconn:
                        rows = sconn.execute(
                            "SELECT domain, COALESCE(NULLIF(source_name, ''), 'Blocklist') AS sname FROM blocked_domains"
                        ).fetchall()
                        by_src = {}
                        for r in rows:
                            d = r["domain"]
                            sn = r["sname"]
                            master_set.add(d)
                            if sn not in by_src:
                                by_src[sn] = set()
                            by_src[sn].add(d)
                        feed_sets = [(name, frozenset({1}), domains) for name, domains in by_src.items()]

                _SHIELD_MEM_SNAPSHOT = _ShieldMemorySnapshot(
                    self.shield_db_path, True, master_set, tuple(feed_sets)
                )
            except Exception as e:
                logger.error("Failed loading Shield domains into RAM cache: %s", e)

    @classmethod
    def invalidate_mem_cache(cls):
        global _SHIELD_MEM_SNAPSHOT
        with _MEM_CACHE_LOCK:
            current = _SHIELD_MEM_SNAPSHOT
            _SHIELD_MEM_SNAPSHOT = _ShieldMemorySnapshot(
                current.path, False, current.domains_set, current.feed_sets
            )

    # ---- Per-Feed Parsed Disk Cache (`cache/feeds/feed_<id>.domains` + `.meta.json`) ----
    def _feed_cache_paths(self, feed_id, active=False, generation=None):
        fid = int(feed_id)
        if active:
            generation = generation or self._active_cache_generation or "legacy"
            cache_dir = os.path.join(self.active_feed_cache_dir, generation)
        else:
            cache_dir = self.feed_cache_dir
        dom_path = os.path.join(cache_dir, f"feed_{fid}.domains")
        meta_path = os.path.join(cache_dir, f"feed_{fid}.meta.json")
        return dom_path, meta_path

    def _migrate_active_feed_cache(self):
        """Move the active generation into the database's service-writable directory."""
        if not os.path.isdir(self.legacy_active_feed_cache_dir):
            return
        try:
            with closing(self._get_shield_conn()) as conn:
                row = conn.execute(
                    "SELECT value FROM dns_settings WHERE key = 'blocklist_active_generation'"
                ).fetchone()
            generation = str(row[0]) if row and row[0] else None
            if not generation:
                return
            old_path = os.path.join(self.legacy_active_feed_cache_dir, generation)
            new_path = os.path.join(self.active_feed_cache_dir, generation)
            if not os.path.isdir(old_path) or os.path.isdir(new_path):
                return
            import shutil
            os.makedirs(self.active_feed_cache_dir, exist_ok=True)
            shutil.copytree(old_path, new_path)
        except Exception as exc:
            # Reads can still fall back to the legacy location. A later successful
            # sync writes a fresh generation into the service-writable location.
            logger.warning("Could not migrate active feed cache to database directory: %s", exc)

    def _load_feed_cache(self, feed_id, expected_url="", active=False, generation=None):
        dom_path, meta_path = self._feed_cache_paths(feed_id, active=active, generation=generation)
        if (active and not os.path.isfile(dom_path)):
            old_dir = os.path.join(
                self.legacy_active_feed_cache_dir,
                generation or self._active_cache_generation or "legacy",
            )
            old_dom = os.path.join(old_dir, f"feed_{int(feed_id)}.domains")
            old_meta = os.path.join(old_dir, f"feed_{int(feed_id)}.meta.json")
            if os.path.isfile(old_dom):
                dom_path, meta_path = old_dom, old_meta
        if not os.path.isfile(dom_path) or not os.path.isfile(meta_path):
            return None, None
        try:
            with open(meta_path, "r", encoding="utf-8") as mf:
                meta = json.load(mf)
            if expected_url and _normalize_url_key(meta.get("url")) != _normalize_url_key(expected_url):
                return None, None
            with open(dom_path, "r", encoding="utf-8") as df:
                text = df.read()
            domains = set(text.splitlines())
            domains.discard("")
            return domains, meta
        except Exception as e:
            logger.debug("Could not read cached feed #%s: %s", feed_id, e)
            return None, None

    def _save_feed_cache(self, feed_id, url, name, domains_set, etag="", last_modified="", active=False, generation=None):
        dom_path, meta_path = self._feed_cache_paths(feed_id, active=active, generation=generation)
        tmp_dom = f"{dom_path}.tmp"
        tmp_meta = f"{meta_path}.tmp"
        try:
            os.makedirs(os.path.dirname(dom_path), exist_ok=True)
            with open(tmp_dom, "w", encoding="utf-8") as df:
                df.write("\n".join(domains_set))
            meta = {
                "id": int(feed_id),
                "url": url,
                "name": name,
                "count": len(domains_set),
                "etag": etag or "",
                "last_modified": last_modified or "",
                "cached_at": time.time(),
            }
            with open(tmp_meta, "w", encoding="utf-8") as mf:
                json.dump(meta, mf)
            os.replace(tmp_dom, dom_path)
            os.replace(tmp_meta, meta_path)
            return True
        except Exception as e:
            logger.debug("Failed writing local cache for feed #%s: %s", feed_id, e)
            return False

    def _remove_feed_cache_files(self, feed_id):
        for p in self._feed_cache_paths(feed_id):
            if os.path.exists(p):
                try:
                    os.remove(p)
                except OSError:
                    pass
        if os.path.isdir(self.active_feed_cache_dir):
            for generation in os.listdir(self.active_feed_cache_dir):
                for p in self._feed_cache_paths(feed_id, active=True, generation=generation):
                    if os.path.exists(p):
                        try:
                            os.remove(p)
                        except OSError:
                            pass
        if os.path.isdir(self.legacy_active_feed_cache_dir):
            for generation in os.listdir(self.legacy_active_feed_cache_dir):
                old_dir = os.path.join(self.legacy_active_feed_cache_dir, generation)
                for filename in (f"feed_{int(feed_id)}.domains", f"feed_{int(feed_id)}.meta.json"):
                    path = os.path.join(old_dir, filename)
                    if os.path.exists(path):
                        try:
                            os.remove(path)
                        except OSError:
                            pass

    def _cleanup_active_feed_cache_generations(self, keep_generation):
        if not os.path.isdir(self.active_feed_cache_dir):
            return
        for generation in os.listdir(self.active_feed_cache_dir):
            if generation == keep_generation:
                continue
            path = os.path.join(self.active_feed_cache_dir, generation)
            if os.path.isdir(path):
                try:
                    import shutil
                    shutil.rmtree(path)
                except OSError as exc:
                    logger.debug("Could not remove old active feed cache snapshot %s: %s", path, exc)

    # ---- Staged Dirty State Tracking (`pending_changes` / `pending_feed_ids`) ----
    @classmethod
    def mark_pending_change(cls, feed_id=None, added=False):
        with _SHIELD_LOCK:
            if feed_id is not None:
                try:
                    sid = int(feed_id)
                    counts = _SHIELD_STATE.setdefault("pending_changes_by_feed", {})
                    counts[sid] = int(counts.get(sid) or 0) + 1
                    _SHIELD_STATE.setdefault("pending_feed_ids", set()).add(sid)
                    if added:
                        _SHIELD_STATE.setdefault("pending_added_feed_ids", set()).add(sid)
                except (ValueError, TypeError):
                    pass
            else:
                _SHIELD_STATE["pending_unattributed_changes"] = int(
                    _SHIELD_STATE.get("pending_unattributed_changes") or 0
                ) + 1
            _SHIELD_STATE["pending_changes"] = (
                sum(_SHIELD_STATE.get("pending_changes_by_feed", {}).values())
                + int(_SHIELD_STATE.get("pending_unattributed_changes") or 0)
            )

    def get_sources(self):
        cat_order = {
            "Ads & Trackers": 0,
            "Malware & Phishing": 1,
            "Parental & Distractions": 2,
            "Custom": 3,
        }
        with _SHIELD_LOCK:
            pending_ids = set(_SHIELD_STATE.get("pending_feed_ids") or set())

        try:
            with closing(self._get_conn()) as conn:
                rows = conn.execute("SELECT * FROM blocklist_sources ORDER BY id ASC").fetchall()
                staged_group_rows = conn.execute(
                    "SELECT source_id, group_id FROM blocklist_source_groups ORDER BY source_id, group_id"
                ).fetchall()
            with closing(self._get_shield_conn()) as sconn:
                active_group_rows = sconn.execute(
                    "SELECT source_id, group_id FROM shield_active_feed_groups ORDER BY source_id, group_id"
                ).fetchall()
                active_feed_ids = {int(r[0]) for r in sconn.execute("SELECT id FROM shield_active_feeds").fetchall()}
            staged_by_id, active_by_id = {}, {}
            for row in staged_group_rows:
                staged_by_id.setdefault(int(row[0]), set()).add(int(row[1]))
            for row in active_group_rows:
                active_by_id.setdefault(int(row[0]), set()).add(int(row[1]))

            out = []
            for r in rows:
                d = dict(r)
                fid = int(d["id"])
                target_group_ids = sorted(staged_by_id.get(fid) or {1})
                active_target_group_ids = sorted(active_by_id.get(fid) or set())
                is_enabled = bool(d.get("enabled"))
                is_active = fid in active_feed_ids
                d["target_group_ids"] = target_group_ids
                d["active_target_group_ids"] = active_target_group_ids
                d["active"] = is_active
                d["display_name"] = (d.get("name") or "").strip() or derive_name_from_url(d["url"])
                d["is_builtin"] = int(bool(d.get("is_builtin")))
                d["enabled"] = int(bool(d.get("enabled")))
                d["category"] = d.get("category") or ("Curated" if d["is_builtin"] else "Custom")
                d["description"] = d.get("description") or ""
                curated_meta = CURATED_BY_URL.get(_normalize_url_key(d.get("url")))
                if d["is_builtin"]:
                    maintainer = (curated_meta.get("maintainer") if curated_meta else "") or (
                        (d.get("source_badge") or "Curated").split("•")[0].strip()
                    )
                    d["maintainer"] = maintainer
                    d["source_badge"] = d.get("source_badge") or f"{maintainer} • Verified"
                    d["origin_badge"] = f"CURATED • {maintainer}"
                else:
                    d["maintainer"] = "User Added"
                    d["source_badge"] = d.get("source_badge") or "Custom URL"
                    d["origin_badge"] = "CUSTOM"
                cnt = int(d.get("domain_count") or d.get("rule_count") or 0)
                d["domain_count"] = d["rule_count"] = cnt
                sync_ts = float(d.get("last_synced_at") or d.get("last_updated") or 0)
                d["last_synced_at"] = d["last_updated"] = sync_ts
                d["last_error"] = d.get("last_error") or ""
                d["pending_sync"] = (
                    fid in pending_ids
                    or is_enabled != is_active
                    or ((is_enabled or is_active) and set(target_group_ids) != set(active_target_group_ids))
                )
                dom_path, _ = self._feed_cache_paths(fid)
                d["is_cached"] = os.path.isfile(dom_path)
                out.append(d)
            out.sort(key=lambda x: (0 if x["is_builtin"] else 1, cat_order.get(x["category"], 9), x["id"]))
            return out
        except Exception as e:
            logger.error("Failed reading blocklist_sources: %s", e)
            return []

    def _reconcile_staged_group_changes(self):
        """Restore visible pending state after restart for staged scope changes."""
        try:
            staged = {}
            with closing(self._get_conn()) as conn:
                feeds = conn.execute("SELECT id, enabled FROM blocklist_sources").fetchall()
                groups = conn.execute(
                    "SELECT source_id, group_id FROM blocklist_source_groups ORDER BY source_id, group_id"
                ).fetchall()
            active = {}
            with closing(self._get_shield_conn()) as sconn:
                active_feeds = {int(r[0]) for r in sconn.execute("SELECT id FROM shield_active_feeds").fetchall()}
                active_groups = sconn.execute(
                    "SELECT source_id, group_id FROM shield_active_feed_groups ORDER BY source_id, group_id"
                ).fetchall()
            for row in groups:
                staged.setdefault(int(row[0]), set()).add(int(row[1]))
            for row in active_groups:
                active.setdefault(int(row[0]), set()).add(int(row[1]))
            staged_feed_ids = {int(row[0]) for row in feeds}
            if active_feeds - staged_feed_ids:
                self.mark_pending_change(None)
            for row in feeds:
                fid = int(row[0])
                is_enabled = bool(row[1])
                is_active = fid in active_feeds
                if is_enabled != is_active or (
                    (is_enabled or is_active)
                    and set(staged.get(fid) or {1}) != set(active.get(fid) or set())
                ):
                    with _SHIELD_LOCK:
                        already_pending = fid in _SHIELD_STATE.setdefault("pending_feed_ids", set())
                    if not already_pending:
                        self.mark_pending_change(fid)
        except Exception as exc:
            logger.warning("Could not restore staged feed group changes: %s", exc)

    def set_source_groups_staged(self, source_id, raw_group_ids, valid_group_ids):
        try:
            sid = int(source_id)
        except (TypeError, ValueError):
            return False, "A valid feed ID is required"
        if not isinstance(raw_group_ids, (list, tuple, set)):
            return False, "Target groups must be supplied as a list"
        try:
            valid_ids = {int(gid) for gid in valid_group_ids}
        except (TypeError, ValueError):
            return False, "Could not validate available client groups"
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
            normalized = {1}
        elif 1 in normalized:
            normalized = {1}
        changed = False
        with closing(self._get_conn()) as conn:
            with conn:
                feed_row = conn.execute(
                    "SELECT enabled FROM blocklist_sources WHERE id = ?", (sid,)
                ).fetchone()
                if not feed_row:
                    return False, f"Blocklist feed #{sid} not found"
                previous = {int(row[0]) for row in conn.execute(
                    "SELECT group_id FROM blocklist_source_groups WHERE source_id = ?", (sid,)
                ).fetchall()}
                changed = previous != normalized
                if changed:
                    conn.execute("DELETE FROM blocklist_source_groups WHERE source_id = ?", (sid,))
                    conn.executemany(
                        "INSERT INTO blocklist_source_groups (source_id, group_id) VALUES (?, ?)",
                        [(sid, gid) for gid in sorted(normalized)],
                    )
        with closing(self._get_shield_conn()) as conn:
            is_active = bool(conn.execute(
                "SELECT 1 FROM shield_active_feeds WHERE id = ?", (sid,)
            ).fetchone())
        needs_sync = bool(feed_row["enabled"]) or is_active
        if changed and needs_sync:
            self.mark_pending_change(sid)
        label = ", ".join(str(gid) for gid in sorted(normalized))
        if changed and needs_sync:
            _append_log(f"Staged target groups for feed #{sid}: {label} (Pending Sync)")
        elif changed:
            _append_log(f"Saved target groups for disabled feed #{sid}: {label} (no sync needed until enabled)")
        return True, {"group_ids": sorted(normalized), "changed": changed, "pending_sync": changed and needs_sync}

    def remove_group_from_staged_assignments(self, group_id, remaining_group_ids):
        """Remove a deleted group from staged feed scopes; restore All if it was last."""
        gid = int(group_id)
        valid_ids = {int(x) for x in remaining_group_ids}
        valid_ids.add(1)
        with closing(self._get_shield_conn()) as sconn:
            active_feed_ids = {int(row[0]) for row in sconn.execute("SELECT id FROM shield_active_feeds")}
        with closing(self._get_conn()) as conn:
            enabled_by_id = {
                int(row[0]): bool(row[1])
                for row in conn.execute("SELECT id, enabled FROM blocklist_sources")
            }
        changes = []
        with closing(self._get_conn()) as conn:
            with conn:
                rows = conn.execute(
                    "SELECT source_id FROM blocklist_source_groups WHERE group_id = ?", (gid,)
                ).fetchall()
                for row in rows:
                    sid = int(row[0])
                    conn.execute(
                        "DELETE FROM blocklist_source_groups WHERE source_id = ? AND group_id = ?",
                        (sid, gid),
                    )
                    for existing in conn.execute(
                        "SELECT group_id FROM blocklist_source_groups WHERE source_id = ?", (sid,)
                    ).fetchall():
                        if int(existing[0]) not in valid_ids:
                            conn.execute(
                                "DELETE FROM blocklist_source_groups WHERE source_id = ? AND group_id = ?",
                                (sid, int(existing[0])),
                            )
                    still = {int(r[0]) for r in conn.execute(
                        "SELECT group_id FROM blocklist_source_groups WHERE source_id = ?", (sid,)
                    ).fetchall() if int(r[0]) in valid_ids}
                    if not still:
                        conn.execute(
                            "INSERT OR IGNORE INTO blocklist_source_groups (source_id, group_id) VALUES (?, 1)",
                            (sid,),
                        )
                        changes.append({"feed_id": sid, "fallback_to_all": True,
                                        "pending_sync": sid in active_feed_ids or enabled_by_id.get(sid, False)})
                    else:
                        changes.append({"feed_id": sid, "fallback_to_all": False,
                                        "pending_sync": sid in active_feed_ids or enabled_by_id.get(sid, False)})
        for item in changes:
            if item["pending_sync"]:
                self.mark_pending_change(item["feed_id"])
        if changes:
            pending_changes = [item for item in changes if item["pending_sync"]]
            fallback_ids = [str(item["feed_id"]) for item in pending_changes if item["fallback_to_all"]]
            if fallback_ids:
                _append_log(
                    "Deleted group removed from feed targets; feeds " + ", ".join(fallback_ids)
                    + " now target All (Pending Sync)."
                )
            elif pending_changes:
                _append_log("Deleted group removed from affected feed targets (Pending Sync).")
        return changes

    def get_total_rules(self):
        self._ensure_mem_cache()
        return len(_SHIELD_MEM_SNAPSHOT.domains_set)

    def toggle_source_staged(self, source_id, enabled):
        sid = int(source_id)
        en_int = 1 if bool(enabled) else 0
        src_name = f"Feed #{sid}"
        with closing(self._get_conn()) as conn:
            with conn:
                row = conn.execute("SELECT name, url FROM blocklist_sources WHERE id = ?", (sid,)).fetchone()
                if not row:
                    return False, f"Blocklist feed #{sid} not found"
                src_name = (row["name"] or "").strip() or derive_name_from_url(row["url"])
                conn.execute("UPDATE blocklist_sources SET enabled = ? WHERE id = ?", (en_int, sid))

        self._sync_shield_feeds_table()
        self.mark_pending_change(sid)
        state_word = "Enabled" if en_int else "Disabled"
        _append_log(f"Staged change: {state_word} \"{src_name}\" (Pending Sync)")
        return True, src_name

    def add_custom_source_staged(self, name, url, category="Custom", description=""):
        raw_url = (url or "").strip()
        if not raw_url:
            return False, "error", "Blocklist URL is required.", None
        if not raw_url.lower().startswith(("http://", "https://")):
            return False, "error", "Blocklist URL must start with http:// or https://", None
        try:
            validate_http_url(raw_url, allow_private=False, resolve_host=False)
        except ValueError as exc:
            return False, "error", str(exc), None

        clean_name = (name or "").strip()
        ukey = _normalize_url_key(raw_url)

        if ukey in CURATED_BY_URL:
            cur_item = CURATED_BY_URL[ukey]
            return (
                False,
                "duplicate_curated",
                f"This URL is already built into Bastion's Curated Gallery as \"{cur_item['name']}\" ({cur_item['category']}). Toggle it on in the Curated Gallery above instead of adding a duplicate.",
                cur_item,
            )

        with closing(self._get_conn()) as conn:
            with conn:
                existing = conn.execute(
                    "SELECT id, name, url, enabled, is_builtin, category FROM blocklist_sources WHERE LOWER(RTRIM(url, '/')) = ?",
                    (ukey,)
                ).fetchone()
                if existing:
                    ex_dict = dict(existing)
                    ex_label = (ex_dict.get("name") or "").strip() or derive_name_from_url(ex_dict["url"])
                    if int(ex_dict.get("is_builtin") or 0) == 1:
                        return (
                            False,
                            "duplicate_curated",
                            f"\"{ex_label}\" is already part of the Curated Blocklist Gallery. Toggle it on in the gallery above.",
                            ex_dict,
                        )
                    return (
                        False,
                        "duplicate_custom",
                        f"This custom feed URL is already added as \"{ex_label}\".",
                        ex_dict,
                    )

                final_label = clean_name or derive_name_from_url(raw_url)
                cur = conn.execute(
                    """
                    INSERT INTO blocklist_sources
                    (name, url, enabled, category, description, source_badge, is_builtin, rule_count, domain_count, last_updated, last_synced_at, last_error)
                    VALUES (?, ?, 1, ?, ?, 'Custom URL', 0, 0, 0, 0, 0, '')
                    """,
                    (final_label, raw_url, category or "Custom", description or "User-configured custom blocklist feed.")
                )
                new_id = int(cur.lastrowid)
                conn.execute(
                    "INSERT OR IGNORE INTO blocklist_source_groups (source_id, group_id) VALUES (?, 1)",
                    (new_id,),
                )

        self._sync_shield_feeds_table()
        self.mark_pending_change(new_id, added=True)
        _append_log(f"Staged new custom feed \"{final_label}\" ({raw_url}) — click Sync Shield to compile.")
        return True, "created", f"Added \"{final_label}\" (Pending Sync)", {"id": new_id, "name": final_label, "url": raw_url}

    def add_source(self, name, url, category="Custom", description=""):
        ok, _, msg, _ = self.add_custom_source_staged(name, url, category=category, description=description)
        return ok, msg

    def update_custom_source_label(self, source_id, new_name):
        sid = int(source_id)
        clean_name = (new_name or "").strip()
        if not clean_name:
            return False, "Label cannot be empty"
        with closing(self._get_conn()) as conn:
            with conn:
                row = conn.execute("SELECT id, is_builtin FROM blocklist_sources WHERE id = ?", (sid,)).fetchone()
                if not row:
                    return False, f"Feed #{sid} not found"
                conn.execute("UPDATE blocklist_sources SET name = ? WHERE id = ?", (clean_name[:48], sid))
        self._sync_shield_feeds_table()
        return True, clean_name[:48]

    def delete_custom_source_staged(self, source_id):
        sid = int(source_id)
        with closing(self._get_conn()) as conn:
            row = conn.execute("SELECT id, name, url, is_builtin, enabled FROM blocklist_sources WHERE id = ?", (sid,)).fetchone()
            if not row:
                return False, f"Feed #{sid} not found"
            label = (row["name"] or "").strip() or derive_name_from_url(row["url"])
            was_enabled = bool(int(row["enabled"] or 0))
            with conn:
                conn.execute("DELETE FROM blocklist_sources WHERE id = ?", (sid,))
                conn.execute("DELETE FROM blocklist_source_groups WHERE source_id = ?", (sid,))

        # Keep the cache until the staged deletion is activated. A restart before
        # Sync Shield must continue serving the last active snapshot.
        self._sync_shield_feeds_table()
        with _SHIELD_LOCK:
            pending_added_ids = _SHIELD_STATE.setdefault("pending_added_feed_ids", set())
            pending_feed_ids = _SHIELD_STATE.setdefault("pending_feed_ids", set())
            pending_counts = _SHIELD_STATE.setdefault("pending_changes_by_feed", {})
            was_staged_add = sid in pending_added_ids
            pending_added_ids.discard(sid)
            pending_feed_ids.discard(sid)
            pending_counts.pop(sid, None)
            _SHIELD_STATE["pending_changes"] = (
                sum(pending_counts.values())
                + int(_SHIELD_STATE.get("pending_unattributed_changes") or 0)
            )
        if was_enabled and not was_staged_add:
            self.mark_pending_change(None)
        _append_log(f"Removed custom feed \"{label}\" (Pending Sync)")
        return True, label

    def remove_source_rules(self, source_id):
        self._sync_shield_feeds_table()

    def _resolve_source_name_for_hit(self, matched_domain, active_group_ids=None, snapshot=None):
        snapshot = snapshot or _SHIELD_MEM_SNAPSHOT
        gids = {int(gid) for gid in (active_group_ids or []) if str(gid).lstrip("-").isdigit()}
        for sname, target_groups, fset in snapshot.feed_sets:
            if 1 not in target_groups and not target_groups.intersection(gids):
                continue
            if matched_domain in fset:
                return sname
        return None

    def get_block_source(self, domain, active_group_ids=None):
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            return None
        self._ensure_mem_cache()
        snapshot = _SHIELD_MEM_SNAPSHOT
        if not snapshot.domains_set:
            return None
        gids = {int(gid) for gid in (active_group_ids or []) if str(gid).lstrip("-").isdigit()}
        # Fast rejection for names absent from all feeds, and a second O(1) check
        # for the common global (All) feed scope before checking custom groups.
        candidates = [clean]
        dot_idx = clean.find(".")
        while dot_idx != -1:
            parent = clean[dot_idx + 1:]
            if "." not in parent:
                break
            candidates.append(parent)
            dot_idx = clean.find(".", dot_idx + 1)
        for candidate in candidates:
            if candidate not in snapshot.domains_set:
                continue
            source = self._resolve_source_name_for_hit(candidate, gids, snapshot)
            if source is not None:
                return source
        return None

    def is_blocked(self, domain):
        self._ensure_mem_cache()
        snapshot = _SHIELD_MEM_SNAPSHOT
        # Callers without a client context (for example Domain Review) need the
        # historical network-wide answer: blocked for at least one target group.
        all_target_groups = {
            group_id
            for _name, group_ids, _domains in snapshot.feed_sets
            for group_id in group_ids
        }
        return self.get_block_source(domain, active_group_ids=all_target_groups) is not None

    @classmethod
    def clear_logs(cls):
        with _SHIELD_LOCK:
            _SHIELD_STATE["logs"].clear()

    @classmethod
    def get_update_status(cls):
        with _SHIELD_LOCK:
            total = _SHIELD_STATE["sources_total"]
            done = _SHIELD_STATE["sources_done"]
            pct = int((done / total) * 100) if total > 0 else (100 if not _SHIELD_STATE["updating"] else 0)
            return {
                "updating": _SHIELD_STATE["updating"],
                "status": _SHIELD_STATE["status"],
                "status_label": _SHIELD_STATE["status_label"],
                "status_detail": _SHIELD_STATE["status_detail"],
                "current_source": _SHIELD_STATE["current_source"],
                "sources_done": done,
                "sources_total": total,
                "progress_pct": pct,
                "rules_parsed": _SHIELD_STATE["rules_parsed"],
                "previous_rules": _SHIELD_STATE.get("previous_rules"),
                "added_rules": _SHIELD_STATE.get("added_rules"),
                "removed_rules": _SHIELD_STATE.get("removed_rules"),
                "unchanged_rules": _SHIELD_STATE.get("unchanged_rules"),
                "last_completed": _SHIELD_STATE["last_completed"],
                "last_error": _SHIELD_STATE["last_error"],
                "warnings": list(_SHIELD_STATE["warnings"]),
                "logs": list(_SHIELD_STATE["logs"]),
                "pending_changes": int(_SHIELD_STATE.get("pending_changes") or 0),
                "pending_feed_ids": sorted(list(_SHIELD_STATE.get("pending_feed_ids") or set())),
            }

    def start_background_update(self, force_refresh=False, queue_if_running=True):
        with _SHIELD_LOCK:
            if _SHIELD_STATE["updating"]:
                if queue_if_running:
                    _SHIELD_STATE["rerun_requested"] = True
                return False, self.get_update_status()

            _SHIELD_STATE.update({
                "updating": True,
                "status": "updating",
                "status_label": "Syncing…",
                "status_detail": "Compiling Shield feeds…",
                "current_source": "Initializing...",
                "sources_done": 0,
                "sources_total": 0,
                "rules_parsed": 0,
                "previous_rules": None,
                "added_rules": None,
                "removed_rules": None,
                "unchanged_rules": None,
                "last_error": None,
                "warnings": [],
                "rerun_requested": False,
            })


        t = threading.Thread(
            target=self._background_worker,
            kwargs={"force_refresh": bool(force_refresh)},
            daemon=True,
        )
        t.start()
        return True, self.get_update_status()

    def _background_worker(self, force_refresh=False):
        try:
            asyncio.run(self._async_locked_sync(force_refresh=force_refresh))
        except Exception as e:
            logger.error("Async Shield Sync wrapper error: %s", e)

    async def _async_locked_sync(self, force_refresh=False):
        lock = _get_async_sync_lock()
        async with lock:
            while True:
                sync_ok = False
                try:
                    await asyncio.to_thread(self.update_lists, force_refresh)
                    sync_ok = True
                except Exception as e:
                    logger.error("Background Shield & Sync failed: %s", e)
                    _append_log(f"ERROR: Shield Sync aborted: {e}")
                    with _SHIELD_LOCK:
                        _SHIELD_STATE["status"] = "error"
                        _SHIELD_STATE["status_label"] = "Error"
                        _SHIELD_STATE["status_detail"] = str(e)
                        _SHIELD_STATE["last_error"] = str(e)

                with _SHIELD_LOCK:
                    if sync_ok:
                        _SHIELD_STATE["pending_changes"] = 0
                        _SHIELD_STATE["pending_feed_ids"].clear()
                        _SHIELD_STATE["pending_changes_by_feed"].clear()
                        _SHIELD_STATE["pending_unattributed_changes"] = 0
                        _SHIELD_STATE["pending_added_feed_ids"].clear()
                    if _SHIELD_STATE["rerun_requested"]:
                        _SHIELD_STATE["rerun_requested"] = False
                        _SHIELD_STATE["sources_done"] = 0
                        _SHIELD_STATE["rules_parsed"] = 0
                        _SHIELD_STATE["warnings"] = []
                        _SHIELD_STATE["last_error"] = None
                        force_refresh = False
                        continue
                    _SHIELD_STATE["updating"] = False
                    _SHIELD_STATE["current_source"] = ""
                    _SHIELD_STATE["last_completed"] = time.time()
                    completed_at = _SHIELD_STATE["last_completed"]
                try:
                    self._set_dns_settings({"blocklist_last_update_at": str(completed_at)})
                except Exception as exc:
                    logger.warning("Could not persist blocklist last-update time: %s", exc)
                break

    def _load_or_fetch_single_feed(self, src, force_refresh=False):
        """
        Fast Cached Feed Loader:
          1. If `force_refresh` is False and a valid local `.domains` cache exists (< 24h old),
             loads the pre-parsed domain set straight from disk in ~40-150ms (skipping download & parsing).
          2. Otherwise downloads, parses using fast string operations (yielding GIL periodically so
             DNS port 53 never stutters), and writes `cache/feeds/feed_<id>.domains`.
        """
        t0 = time.perf_counter()
        source_id = int(src["id"])
        orig_name = (src.get("name") or "").strip()
        url = src["url"].strip()
        is_builtin = bool(src.get("is_builtin"))
        fallback_name = orig_name or derive_name_from_url(url)

        cached_domains, cached_meta = self._load_feed_cache(source_id, expected_url=url)
        now = time.time()

        if (
            not force_refresh
            and cached_domains is not None
            and len(cached_domains) > 0
            and cached_meta is not None
            and (now - float(cached_meta.get("cached_at") or 0)) < FEED_CACHE_TTL_SEC
        ):
            elapsed = time.perf_counter() - t0
            return {
                "id": source_id,
                "name": orig_name or cached_meta.get("name") or fallback_name,
                "name_updated": False,
                "url": url,
                "domains": cached_domains,
                "count": len(cached_domains),
                "elapsed": elapsed,
                "from_cache": True,
            }

        headers = {
            "User-Agent": "Mozilla/5.0 (compatible; Bastion-ShieldSync/3.0)",
            "Accept": "text/plain, */*;q=0.8",
            "Accept-Encoding": "gzip, deflate",
        }
        if not force_refresh and cached_meta:
            if cached_meta.get("etag"):
                headers["If-None-Match"] = cached_meta["etag"]
            if cached_meta.get("last_modified"):
                headers["If-Modified-Since"] = cached_meta["last_modified"]

        req = urllib.request.Request(url, headers=headers)
        try:
            with safe_urlopen(req, timeout=30, allow_private=False) as resp:
                raw_bytes = resp.read()
                enc = (resp.headers.get("Content-Encoding") or "").lower()
                if "gzip" in enc or raw_bytes[:2] == b"\x1f\x8b":
                    raw_bytes = gzip.decompress(raw_bytes)
                elif "deflate" in enc:
                    raw_bytes = zlib.decompress(raw_bytes)
                etag = (resp.headers.get("ETag") or "").strip()
                last_mod = (resp.headers.get("Last-Modified") or "").strip()
        except urllib.error.HTTPError as he:
            if he.code == 304 and cached_domains is not None:
                self._save_feed_cache(
                    source_id,
                    url,
                    fallback_name,
                    cached_domains,
                    etag=cached_meta.get("etag", ""),
                    last_modified=cached_meta.get("last_modified", ""),
                )
                return {
                    "id": source_id,
                    "name": fallback_name,
                    "name_updated": False,
                    "url": url,
                    "domains": cached_domains,
                    "count": len(cached_domains),
                    "elapsed": time.perf_counter() - t0,
                    "from_cache": True,
                }
            if cached_domains is not None and len(cached_domains) > 0:
                _append_log(f"Network HTTP {he.code} for \"{fallback_name}\"; using local cached feed ({len(cached_domains):,} domains)")
                return {
                    "id": source_id,
                    "name": fallback_name,
                    "name_updated": False,
                    "url": url,
                    "domains": cached_domains,
                    "count": len(cached_domains),
                    "elapsed": time.perf_counter() - t0,
                    "from_cache": True,
                }
            raise
        except Exception:
            if cached_domains is not None and len(cached_domains) > 0:
                _append_log(f"Offline fallback for \"{fallback_name}\"; loaded {len(cached_domains):,} domains from local cache")
                return {
                    "id": source_id,
                    "name": fallback_name,
                    "name_updated": False,
                    "url": url,
                    "domains": cached_domains,
                    "count": len(cached_domains),
                    "elapsed": time.perf_counter() - t0,
                    "from_cache": True,
                }
            raise

        text = raw_bytes.decode("utf-8", errors="ignore")
        lines = text.splitlines()

        detected_name = orig_name
        name_updated = False
        if not detected_name and not is_builtin:
            header_title = extract_title_from_lines(lines[:35])
            if header_title:
                detected_name = header_title
            else:
                detected_name = derive_name_from_url(url)
            name_updated = True
        elif not detected_name:
            detected_name = derive_name_from_url(url)

        parsed_domains = set()
        for idx, raw_line in enumerate(lines):
            # Yield GIL briefly every 50,000 lines so live UDP/TCP DNS resolution never experiences jitter
            if idx & 0xFFFF == 0 and idx > 0:
                time.sleep(0)
            dom = parse_blocklist_line(raw_line)
            if dom:
                parsed_domains.add(dom)

        if parsed_domains:
            self._save_feed_cache(
                source_id,
                url,
                detected_name,
                parsed_domains,
                etag=etag,
                last_modified=last_mod,
            )

        elapsed = time.perf_counter() - t0
        return {
            "id": source_id,
            "name": detected_name,
            "name_updated": name_updated,
            "url": url,
            "domains": parsed_domains,
            "count": len(parsed_domains),
            "elapsed": elapsed,
            "from_cache": False,
        }

    def _load_global_exact_whitelist_set(self):
        wl = set()
        try:
            with closing(self._get_conn()) as conn:
                rows = conn.execute(
                    "SELECT pattern, type, COALESCE(rule_action, 'allow') AS rule_action, "
                    "COALESCE(group_ids, '[1]') AS group_ids, COALESCE(group_id, 1) AS group_id "
                    "FROM whitelist_entries"
                ).fetchall()
                for r in rows:
                    if str(r["rule_action"] or "allow").lower() != "allow":
                        continue
                    if str(r["type"] or "Exact").lower() != "exact":
                        continue
                    gids_str = str(r["group_ids"] or "[1]")
                    if "1" in gids_str or int(r["group_id"] or 1) == 1:
                        pat = str(r["pattern"] or "").lower().strip().rstrip(".")
                        if pat:
                            wl.add(pat)
        except Exception:
            pass
        return wl

    def _atomic_swap_shield_state(
        self, master_domains, feed_sets, feeds_snapshot=None, active_feed_groups=None,
        active_cache_generation=None,
    ):
        """
        Atomically publishes the in-memory O(1) lookup snapshot and updates
        `shield_feeds` metadata inside `shield.db` in ~5ms without writing 2.3M rows into SQLite B-Trees.
        """
        t_db = time.perf_counter()
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)

        with _SYNC_WORKER_MUTEX:
            with closing(self._get_shield_conn()) as sconn:
                sconn.row_factory = sqlite3.Row
                with sconn:
                    if feeds_snapshot is not None:
                        sconn.execute("DELETE FROM shield_feeds")
                        if feeds_snapshot:
                            sconn.executemany(
                                """
                                INSERT INTO shield_feeds
                                (id, name, url, enabled, category, description, source_badge, is_builtin, rule_count, domain_count, last_updated, last_synced_at, last_error)
                                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                                """,
                                [
                                    (
                                        int(s["id"]),
                                        s.get("name") or derive_name_from_url(s["url"]),
                                        s["url"],
                                        int(s.get("enabled") or 0),
                                        s.get("category") or "Custom",
                                        s.get("description") or "",
                                        s.get("source_badge") or ("Curated Feed" if s.get("is_builtin") else "Custom Feed"),
                                        int(s.get("is_builtin") or 0),
                                        int(s.get("domain_count") or s.get("rule_count") or 0),
                                        int(s.get("domain_count") or s.get("rule_count") or 0),
                                        float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                        float(s.get("last_synced_at") or s.get("last_updated") or 0),
                                        s.get("last_error") or "",
                                    )
                                    for s in feeds_snapshot
                                ],
                            )
                        active_rows = [f for f in feeds_snapshot if int(f.get("enabled") or 0)]
                        sconn.execute("DELETE FROM shield_active_feed_groups")
                        sconn.execute("DELETE FROM shield_active_feeds")
                        if active_rows:
                            sconn.executemany(
                                "INSERT INTO shield_active_feeds (id, name, url) VALUES (?, ?, ?)",
                                [(int(f["id"]), f.get("name") or derive_name_from_url(f["url"]), f["url"])
                                 for f in active_rows],
                            )
                            group_rows = []
                            assignments = active_feed_groups or {}
                            for feed in active_rows:
                                fid = int(feed["id"])
                                group_ids = assignments.get(fid) or {1}
                                group_rows.extend((fid, int(gid)) for gid in sorted(group_ids))
                            sconn.executemany(
                                "INSERT INTO shield_active_feed_groups (source_id, group_id) VALUES (?, ?)",
                                group_rows,
                            )
                        sconn.execute(
                            "INSERT OR REPLACE INTO dns_settings (key, value) VALUES ('blocklist_active_groups_initialized', '1')"
                        )
                        if active_cache_generation:
                            sconn.execute(
                                "INSERT OR REPLACE INTO dns_settings (key, value) VALUES ('blocklist_active_generation', ?)",
                                (active_cache_generation,),
                            )

        global _SHIELD_MEM_SNAPSHOT
        with _MEM_CACHE_LOCK:
            _SHIELD_MEM_SNAPSHOT = _ShieldMemorySnapshot(
                self.shield_db_path, True, master_domains, tuple(feed_sets)
            )
        if active_cache_generation:
            self._active_cache_generation = active_cache_generation
            self._cleanup_active_feed_cache_generations(active_cache_generation)

        return time.perf_counter() - t_db

    def _count_rule_delta(self, new_domains):
        """Count exact unique-domain additions and removals without allocating diff sets."""
        self._ensure_mem_cache()
        with _MEM_CACHE_LOCK:
            snapshot = _SHIELD_MEM_SNAPSHOT
            previous_domains = (
                snapshot.domains_set
                if snapshot.loaded and snapshot.path == self.shield_db_path
                else set()
            )

        added = sum(1 for domain in new_domains if domain not in previous_domains)
        removed = sum(1 for domain in previous_domains if domain not in new_domains)
        return len(previous_domains), added, removed, len(new_domains) - added

    def update_lists(self, force_refresh=False):
        t_start = time.perf_counter()
        now = time.time()

        mode_str = "FORCE REFRESH (re-downloading all feeds)" if force_refresh else "FAST CACHED SYNC (using local feed cache where fresh)"
        _append_log(f"Starting Shield & Sync compiler [{mode_str}]…")

        with closing(self._get_conn()) as conn:
            conn.row_factory = sqlite3.Row
            sources = [
                dict(r) for r in conn.execute(
                    "SELECT id, name, url, is_builtin FROM blocklist_sources WHERE enabled = 1 ORDER BY id ASC"
                ).fetchall()
            ]
            staged_group_rows = conn.execute(
                "SELECT source_id, group_id FROM blocklist_source_groups ORDER BY source_id, group_id"
            ).fetchall()
        active_feed_groups = {}
        for row in staged_group_rows:
            active_feed_groups.setdefault(int(row[0]), set()).add(int(row[1]))
        for source in sources:
            active_feed_groups.setdefault(int(source["id"]), {1})

        total_sources = len(sources)
        with _SHIELD_LOCK:
            _SHIELD_STATE["sources_total"] = total_sources
            _SHIELD_STATE["sources_done"] = 0
            _SHIELD_STATE["rules_parsed"] = 0
            _SHIELD_STATE["warnings"] = []
            _SHIELD_STATE["last_error"] = None

        if total_sources == 0:
            _append_log("No enabled blocklists found; clearing active Shield rules.")
            with closing(self._get_conn()) as conn:
                conn.row_factory = sqlite3.Row
                with conn:
                    conn.execute("UPDATE blocklist_sources SET rule_count = 0, domain_count = 0, last_error = '';")
                all_feeds = [dict(r) for r in conn.execute("SELECT * FROM blocklist_sources ORDER BY id ASC").fetchall()]
            empty_domains = set()
            previous_total, added, removed, unchanged = self._count_rule_delta(empty_domains)
            active_generation = uuid.uuid4().hex
            os.makedirs(os.path.join(self.active_feed_cache_dir, active_generation), exist_ok=True)
            delta_detail = f"{added:,} added, {removed:,} removed, {unchanged:,} unchanged"
            with _SHIELD_LOCK:
                _SHIELD_STATE["previous_rules"] = previous_total
                _SHIELD_STATE["added_rules"] = added
                _SHIELD_STATE["removed_rules"] = removed
                _SHIELD_STATE["unchanged_rules"] = unchanged
                _SHIELD_STATE["current_source"] = ""
                _SHIELD_STATE["status_detail"] = f"Comparing active and compiled Shield rules: {delta_detail}"
            _append_log(f"Rule change summary: {delta_detail} (previously {previous_total:,}, now 0).")
            db_sec = self._atomic_swap_shield_state(
                empty_domains, [], feeds_snapshot=all_feeds, active_feed_groups={},
                active_cache_generation=active_generation,
            )
            with _SHIELD_LOCK:
                _SHIELD_STATE["status"] = "healthy"
                _SHIELD_STATE["status_label"] = "Healthy"
                _SHIELD_STATE["status_detail"] = f"0 active lists | Rule changes: {delta_detail}"
                _SHIELD_STATE["rules_parsed"] = 0
            _append_log(f"Atomic Shield swap complete in {db_sec:.2f}s — 0 rules active across target groups; {added:,} added, {removed:,} removed.")
            return 0

        # Use 2 threads max on Raspberry Pi so background downloads/parsing never starve the main event loop
        workers = min(2, max(1, total_sources))
        feed_results = []
        source_updates = []
        warnings = []
        failed_count = 0
        cached_hit_count = 0

        with ThreadPoolExecutor(max_workers=workers) as pool:
            future_to_src = {
                pool.submit(self._load_or_fetch_single_feed, src, force_refresh): src
                for src in sources
            }
            done_count = 0

            for fut in as_completed(future_to_src):
                src = future_to_src[fut]
                fallback_label = (src.get("name") or "").strip() or derive_name_from_url(src["url"])
                done_count += 1

                try:
                    res = fut.result()
                    cnt = res["count"]
                    from_cache = bool(res.get("from_cache"))
                    if from_cache:
                        cached_hit_count += 1

                    if cnt == 0:
                        warn_msg = f"{res['name']} returned 0 valid domains"
                        warnings.append(warn_msg)
                        failed_count += 1
                        source_updates.append((res["id"], res["name"], False, None, now, "Parsed 0 valid domains"))
                        _append_log(f"WARNING: \"{res['name']}\" parsed 0 valid domains ({res['elapsed']:.2f}s)")
                    else:
                        feed_results.append(res)
                        tag = "disk cache" if from_cache else "downloaded & cached"
                        source_updates.append((res["id"], res["name"], res["name_updated"], cnt, now, ""))
                        _append_log(f"Loaded \"{res['name']}\" [{tag}] -> {cnt:,} domains ({res['elapsed']:.2f}s)")

                except Exception as e:
                    failed_count += 1
                    err_reason = str(e)
                    warn_msg = f"{fallback_label} ({err_reason})"
                    warnings.append(warn_msg)
                    source_updates.append((src["id"], fallback_label, False, None, now, err_reason))
                    _append_log(f"WARNING: Failed to load \"{fallback_label}\" -> {err_reason}")

                with _SHIELD_LOCK:
                    _SHIELD_STATE["sources_done"] = done_count
                    _SHIELD_STATE["current_source"] = fallback_label

        if failed_count:
            with closing(self._get_conn()) as conn:
                with conn:
                    for sid, _name, _name_upd, cnt, _ts, err_str in source_updates:
                        if cnt is None:
                            conn.execute(
                                "UPDATE blocklist_sources SET last_error = ? WHERE id = ?",
                                (err_str, sid),
                            )
            failure_detail = "; ".join(warnings)
            with _SHIELD_LOCK:
                _SHIELD_STATE["warnings"] = warnings
                _SHIELD_STATE["status"] = "error"
                _SHIELD_STATE["status_label"] = "Sync Aborted"
                _SHIELD_STATE["status_detail"] = (
                    f"{failed_count} of {total_sources} feeds failed; the previously active Shield snapshot remains in use. "
                    f"{failure_detail}"
                )
                _SHIELD_STATE["last_error"] = failure_detail
            _append_log(
                f"ERROR: Sync aborted because {failed_count} feed(s) failed; the active Shield snapshot was not changed."
            )
            raise RuntimeError(f"{failed_count} blocklist feed(s) failed; active Shield snapshot was kept")

        # Fast C-level Set Union (`master_domains.update(...)`) & Whitelist Subtraction (`master_domains -= whitelist`)
        t_union = time.perf_counter()
        feed_results.sort(key=lambda r: int(r["id"]))
        master_domains = set()
        feed_sets = []
        raw_total = 0

        whitelist_set = self._load_global_exact_whitelist_set()
        for res in feed_results:
            dom_set = res["domains"]
            raw_total += len(dom_set)
            if whitelist_set:
                dom_set = dom_set - whitelist_set
            master_domains.update(dom_set)
            group_ids = frozenset(active_feed_groups.get(int(res["id"])) or {1})
            feed_sets.append((res["name"], group_ids, dom_set))

        unique_total = len(master_domains)
        union_elapsed = time.perf_counter() - t_union
        _append_log(
            f"Combined {raw_total:,} raw domains -> {unique_total:,} unique domains in {union_elapsed:.2f}s "
            f"({cached_hit_count}/{total_sources} feeds served from instant local cache)"
        )
        previous_total, added, removed, unchanged = self._count_rule_delta(master_domains)
        delta_detail = f"{added:,} added, {removed:,} removed, {unchanged:,} unchanged"
        with _SHIELD_LOCK:
            _SHIELD_STATE["rules_parsed"] = unique_total
            _SHIELD_STATE["previous_rules"] = previous_total
            _SHIELD_STATE["added_rules"] = added
            _SHIELD_STATE["removed_rules"] = removed
            _SHIELD_STATE["unchanged_rules"] = unchanged
            _SHIELD_STATE["current_source"] = ""
            _SHIELD_STATE["status_detail"] = f"Comparing active and compiled Shield rules: {delta_detail}"
        _append_log(f"Rule change summary: {delta_detail} (previously {previous_total:,}, now {unique_total:,}).")

        with closing(self._get_conn()) as conn:
            conn.row_factory = sqlite3.Row
            with conn:
                for sid, sname, name_upd, cnt, ts, err_str in source_updates:
                    if cnt is None:
                        conn.execute(
                            "UPDATE blocklist_sources SET last_error = ? WHERE id = ?",
                            (err_str, sid)
                        )
                    elif name_upd:
                        conn.execute(
                            """
                            UPDATE blocklist_sources
                            SET name = ?, rule_count = ?, domain_count = ?, last_updated = ?, last_synced_at = ?, last_error = ?
                            WHERE id = ?
                            """,
                            (sname, cnt, cnt, ts, ts, err_str, sid)
                        )
                    else:
                        conn.execute(
                            """
                            UPDATE blocklist_sources
                            SET rule_count = ?, domain_count = ?, last_updated = ?, last_synced_at = ?, last_error = ?
                            WHERE id = ?
                            """,
                            (cnt, cnt, ts, ts, err_str, sid)
                        )
                conn.execute("UPDATE blocklist_sources SET rule_count = 0, domain_count = 0, last_error = '' WHERE enabled = 0;")
            all_feeds = [dict(r) for r in conn.execute("SELECT * FROM blocklist_sources ORDER BY id ASC").fetchall()]

        # Prepare a complete immutable cache generation before publishing its pointer.
        # A crash here leaves the old generation active and only an orphan directory.
        active_generation = uuid.uuid4().hex
        os.makedirs(os.path.join(self.active_feed_cache_dir, active_generation), exist_ok=True)
        for res in feed_results:
            _raw_domains, cache_meta = self._load_feed_cache(
                res["id"], expected_url=res["url"]
            )
            cache_saved = self._save_feed_cache(
                res["id"], res["url"], res["name"], res["domains"],
                etag=(cache_meta or {}).get("etag", ""),
                last_modified=(cache_meta or {}).get("last_modified", ""),
                active=True, generation=active_generation,
            )
            if not cache_saved:
                raise RuntimeError(
                    f"Could not save active cache for {res['name']}; the previous Shield snapshot remains active"
                )

        db_elapsed = self._atomic_swap_shield_state(
            master_domains, feed_sets, feeds_snapshot=all_feeds, active_feed_groups=active_feed_groups,
            active_cache_generation=active_generation,
        )
        active_ids = {int(feed["id"]) for feed in all_feeds}
        for filename in os.listdir(self.feed_cache_dir):
            match = re.fullmatch(r"feed_(\d+)\.domains", filename)
            if match and int(match.group(1)) not in active_ids:
                self._remove_feed_cache_files(int(match.group(1)))
        total_elapsed = time.perf_counter() - t_start

        with _SHIELD_LOCK:
            _SHIELD_STATE["rules_parsed"] = unique_total
            _SHIELD_STATE["warnings"] = warnings
            if failed_count == total_sources and total_sources > 0:
                _SHIELD_STATE["status"] = "error"
                _SHIELD_STATE["status_label"] = "Error"
                _SHIELD_STATE["status_detail"] = f"{'; '.join(warnings)} | Rule changes: {delta_detail}"
                _SHIELD_STATE["last_error"] = "; ".join(warnings)
            elif warnings:
                _SHIELD_STATE["status"] = "warning"
                _SHIELD_STATE["status_label"] = "Warning"
                _SHIELD_STATE["status_detail"] = f"{'; '.join(warnings)} | Rule changes: {delta_detail}"
                _SHIELD_STATE["last_error"] = "; ".join(warnings)
            else:
                _SHIELD_STATE["status"] = "healthy"
                _SHIELD_STATE["status_label"] = "Healthy"
                _SHIELD_STATE["status_detail"] = f"All {total_sources} lists synced ({cached_hit_count} cached) | Rule changes: {delta_detail}"
                _SHIELD_STATE["last_error"] = None

        _append_log(
            f"Atomic Shield swap complete in {db_elapsed:.2f}s (total {total_elapsed:.2f}s) — "
            f"{unique_total:,} unique Shield rules across target groups active; {added:,} added, {removed:,} removed."
        )
        return unique_total
