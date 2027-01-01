import asyncio
import ipaddress
import json
import logging
import os
import platform
import re
import socket
import sqlite3
import subprocess
import threading
import time
from contextlib import closing
import dns.message
import dns.query
import dns.rdatatype
import dns.reversename
from core.services import SERVICES_BY_ID
from core.guards import normalize_group_ids

logger = logging.getLogger("BastionClients")

CLIENT_DORMANT_AFTER_SECONDS = 7 * 24 * 60 * 60

MAC_RE = re.compile(r"([0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5})")
ARP_MACOS_RE = re.compile(r"\((\d{1,3}(?:\.\d{1,3}){3})\)\s+at\s+([0-9a-fA-F:]{11,17})")
IP_NEIGH_ALL_RE = re.compile(
    r"^(\S+)\s+.*?\blladdr\s+([0-9a-fA-F:]{11,17})\s+(\S+)",
    re.MULTILINE
)
NDP_MACOS_RE = re.compile(
    r"^([0-9a-fA-F:]+(?:%[^\s]+)?)\s+([0-9a-fA-F:]{11,17})\s+",
    re.MULTILINE
)


def normalize_ip(raw_ip):
    """Normalizes IPv4, IPv6, and IPv6-mapped IPv4 (::ffff:x.x.x.x) to canonical lowercase string."""
    if not raw_ip:
        return ""
    s = str(raw_ip).strip()
    if "%" in s:
        s = s.split("%", 1)[0]
    try:
        ip_obj = ipaddress.ip_address(s)
        if getattr(ip_obj, "ipv4_mapped", None) is not None:
            return str(ip_obj.ipv4_mapped).lower()
        return str(ip_obj).lower()
    except ValueError:
        s_low = s.lower()
        return s_low[7:] if s_low.startswith("::ffff:") else s_low


def canonical_client_key(display_name, fallback_ip=""):
    """
    Produces a case-insensitive canonical identity key for a client:
    uses the trimmed lowercase display label/hostname whenever available,
    falling back to the normalized IP address only when no label exists.
    """
    label = (display_name or "").strip()
    if label:
        return label.lower()
    return normalize_ip(fallback_ip)


def _sort_device_ips(ips_iterable):
    """Sorts a device's IP list with IPv4 addresses first, followed by global IPv6 and link-local IPv6."""
    unique = {normalize_ip(ip) for ip in (ips_iterable or []) if normalize_ip(ip)}
    def _ip_rank(ip_s):
        if ":" not in ip_s:
            return (0, ip_s)
        if ip_s.startswith("fe80:"):
            return (2, ip_s)
        return (1, ip_s)
    return sorted(unique, key=_ip_rank)


def normalize_mac(raw_mac):
    """Normalizes any MAC string into lowercase colon-separated aa:bb:cc:dd:ee:ff format."""
    if not raw_mac:
        return None
    raw = raw_mac.strip().lower().replace("-", ":")
    parts = raw.split(":")
    if len(parts) != 6:
        return None
    try:
        norm = ":".join(f"{int(p, 16):02x}" for p in parts)
        if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return None
        return norm
    except ValueError:
        return None


def detect_default_gateway():
    """Detects the local network gateway IP on Linux or macOS for reverse PTR lookups."""
    sys_name = platform.system().lower()
    try:
        if sys_name == "linux" and os.path.exists("/proc/net/route"):
            with open("/proc/net/route", "r", encoding="utf-8") as f:
                for line in f.readlines()[1:]:
                    fields = line.strip().split()
                    if len(fields) >= 3 and fields[1] == "00000000":
                        gw_hex = fields[2]
                        octets = [str(int(gw_hex[i:i + 2], 16)) for i in range(6, -1, -2)]
                        gw_ip = ".".join(octets)
                        if gw_ip and gw_ip != "0.0.0.0":
                            return gw_ip
        elif sys_name == "darwin":
            out = subprocess.check_output(
                ["route", "-n", "get", "default"],
                stderr=subprocess.DEVNULL,
                timeout=1.5
            ).decode("utf-8", errors="ignore")
            m = re.search(r"gateway:\s*(\d{1,3}(?:\.\d{1,3}){3})", out)
            if m:
                return m.group(1)
    except Exception:
        pass
    return None


class ClientManager:
    def __init__(self, db_path="data/cache.db", shield_db_path=None):
        self.db_path = db_path
        db_dir = os.path.dirname(os.path.abspath(self.db_path))
        self.shield_db_path = os.path.abspath(shield_db_path or os.path.join(db_dir, "shield.db"))
        self._lock = threading.RLock()
        self.by_mac = {}                  # mac_address -> dict record
        self.by_ip = {}                   # normalized_ip (IPv4 or IPv6) -> mac_address
        self.ips_by_mac = {}              # mac_address -> set of all normalized IPs (IPv4 + IPv6)
        self.groups_by_id = {}            # int(group_id) -> {"id", "name", "description", "is_builtin", "block_all_access"}
        self.member_groups = {}           # mac_address -> set of explicitly assigned int(group_ids) (never empty)
        self.group_blocked_services = {}  # int(group_id) -> set of blocked service_ids
        self.timed_group_service_overrides = {}  # int(group_id) -> {service_id: bool}
        self.compiled_group_policies = {} # int(group_id) -> {"name", "block_all", "exact_domains": dict, "suffixes": tuple}
        self.client_blocked_services = {} # mac_address -> set of blocked service_ids
        self.timed_client_service_overrides = {} # client key -> {service_id: bool}
        self.compiled_client_policies = {} # norm_ip / mac / canonical_key -> {"service_ids": tuple, "exact_domains": dict, "suffixes": tuple}
        self.all_group_id = 1
        self._pending_ips = set()
        self._ptr_checked_ips = {}
        self.gateway_ip = detect_default_gateway()

        # "Hold new devices": replaced atomically so the DNS hot path reads them without a lock.
        self.hold_new_devices = False
        self.approved_devices = frozenset()      # MAC addresses, or "ip:x" for unidentified devices
        self._hold_exempt_ips = frozenset()

        self._init_db()
        self._load_from_db()
        self._load_device_hold()

    def _get_conn(self):
        os.makedirs(os.path.dirname(os.path.abspath(self.db_path)), exist_ok=True)
        conn = sqlite3.connect(self.db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _get_shield_conn(self):
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        conn = sqlite3.connect(self.shield_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_db(self):
        with closing(self._get_conn()) as conn:
            with conn:
                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS clients (
                        mac_address TEXT PRIMARY KEY,
                        last_ip TEXT,
                        auto_hostname TEXT,
                        custom_name TEXT,
                        first_seen REAL NOT NULL,
                        last_seen REAL NOT NULL
                    );
                    CREATE INDEX IF NOT EXISTS idx_clients_last_ip ON clients(last_ip);
                    CREATE INDEX IF NOT EXISTS idx_clients_last_seen ON clients(last_seen);

                    CREATE TABLE IF NOT EXISTS client_groups (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        name TEXT UNIQUE NOT NULL,
                        description TEXT DEFAULT '',
                        is_builtin INTEGER DEFAULT 0,
                        block_all_access INTEGER DEFAULT 0
                    );

                    CREATE TABLE IF NOT EXISTS client_group_members (
                        mac_address TEXT NOT NULL,
                        group_id INTEGER NOT NULL,
                        PRIMARY KEY (mac_address, group_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_cgm_mac ON client_group_members(mac_address);
                    CREATE INDEX IF NOT EXISTS idx_cgm_gid ON client_group_members(group_id);

                    CREATE TABLE IF NOT EXISTS group_blocked_services (
                        group_id INTEGER NOT NULL,
                        service_id TEXT NOT NULL,
                        PRIMARY KEY (group_id, service_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_gbs_gid ON group_blocked_services(group_id);

                    CREATE TABLE IF NOT EXISTS client_blocked_services (
                        client_key TEXT NOT NULL,
                        service_id TEXT NOT NULL,
                        PRIMARY KEY (client_key, service_id)
                    );
                    CREATE INDEX IF NOT EXISTS idx_cbs_ckey ON client_blocked_services(client_key);
                """)

                gcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(client_groups)").fetchall()}
                if "block_all_access" not in gcols:
                    conn.execute("ALTER TABLE client_groups ADD COLUMN block_all_access INTEGER DEFAULT 0")

                conn.execute(
                    "INSERT OR IGNORE INTO client_groups (id, name, description, is_builtin, block_all_access) "
                    "VALUES (1, 'All', 'Default global group', 1, 0)"
                )
                conn.execute(
                    "UPDATE client_groups SET is_builtin = 1 WHERE LOWER(name) = 'all'"
                )

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.executescript("""
                        CREATE TABLE IF NOT EXISTS client_blocked_services (
                            client_key TEXT NOT NULL,
                            service_id TEXT NOT NULL,
                            PRIMARY KEY (client_key, service_id)
                        );
                        CREATE INDEX IF NOT EXISTS idx_cbs_client_key ON client_blocked_services(client_key);
                    """)
        except Exception as e:
            logger.error("Failed initializing client_blocked_services in shield.db: %s", e)

    # ---- Hold new devices until an administrator approves them ----
    def _load_device_hold(self):
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("CREATE TABLE IF NOT EXISTS device_hold (id INTEGER PRIMARY KEY CHECK (id = 1), enabled INTEGER NOT NULL)")
                    sconn.execute("CREATE TABLE IF NOT EXISTS approved_devices (device_key TEXT PRIMARY KEY, approved_at REAL NOT NULL)")
                    row = sconn.execute("SELECT enabled FROM device_hold WHERE id = 1").fetchone()
                    keys = [r[0] for r in sconn.execute("SELECT device_key FROM approved_devices")]
            self.approved_devices = frozenset(keys)
            self._hold_exempt_ips = self._detect_local_ips()
            self.hold_new_devices = bool(row and row[0])
        except Exception as e:
            logger.error("Failed loading new-device hold settings; devices are not being held: %s", e)

    @staticmethod
    def _detect_local_ips():
        """The appliance's own addresses, which must never be held."""
        found = set()
        try:
            found.update(info[4][0] for info in socket.getaddrinfo(socket.gethostname(), None))
        except OSError:
            pass
        # Connecting a UDP socket sends nothing; it only selects the outgoing address.
        for family, target in ((socket.AF_INET, "192.0.2.1"), (socket.AF_INET6, "2001:db8::1")):
            try:
                with socket.socket(family, socket.SOCK_DGRAM) as probe:
                    probe.connect((target, 9))
                    found.add(probe.getsockname()[0])
            except OSError:
                pass
        return frozenset(ip for ip in (normalize_ip(x) for x in found) if ip)

    def _is_hold_exempt(self, ip):
        if ip == self.gateway_ip or ip in self._hold_exempt_ips:
            return True
        try:
            return ipaddress.ip_address(ip).is_loopback
        except ValueError:
            return False

    def hold_status_for_ip(self, ip):
        """None to serve the query, "held" for an unapproved device, "unidentified" until its MAC is known."""
        if not self.hold_new_devices or not ip or self._is_hold_exempt(ip):
            return None
        owner = self.by_ip.get(ip)
        if owner and not owner.startswith("ip:"):
            return None if owner in self.approved_devices else "held"
        return None if f"ip:{ip}" in self.approved_devices else "unidentified"

    def _approve_locked(self, keys):
        keys = set(keys) - self.approved_devices
        if not keys:
            return
        now = time.time()
        with closing(self._get_shield_conn()) as sconn:
            with sconn:
                sconn.executemany("INSERT OR IGNORE INTO approved_devices (device_key, approved_at) VALUES (?, ?)",
                                  [(key, now) for key in sorted(keys)])
        self.approved_devices = self.approved_devices | keys

    def set_hold_new_devices(self, enabled):
        enabled = bool(enabled)
        with self._lock:
            if enabled and not self.hold_new_devices:
                # Everything already on the network keeps working.
                self._hold_exempt_ips = self._detect_local_ips()
                self._approve_locked(self.by_mac)
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("INSERT OR REPLACE INTO device_hold (id, enabled) VALUES (1, ?)", (int(enabled),))
            self.hold_new_devices = enabled

    def approve_device(self, key):
        key = str(key or "").strip().lower()
        with self._lock:
            if key not in self.by_mac:
                return False, "Unknown device"
            self._approve_locked({key})
        return True, key

    def get_device_hold_state(self):
        with self._lock:
            pending = []
            if self.hold_new_devices:
                for key, rec in self.by_mac.items():
                    if key in self.approved_devices:
                        continue
                    ips = [ip for ip in _sort_device_ips(self.ips_by_mac.get(key, set())) if self.by_ip.get(ip) == key]
                    if ips and all(self._is_hold_exempt(ip) for ip in ips):
                        continue
                    pending.append({
                        "key": key,
                        "name": self._compute_display_name(rec),
                        "ips": ips,
                        "identified": not key.startswith("ip:"),
                        "first_seen": rec.get("first_seen"),
                        "last_seen": rec.get("last_seen"),
                    })
            pending.sort(key=lambda d: float(d["last_seen"] or 0), reverse=True)
            return {"enabled": self.hold_new_devices, "pending": pending}

    def resolve_group_id_locked(self, raw_group):
        if raw_group is None:
            return None
        try:
            gid = int(raw_group)
            if gid in self.groups_by_id:
                return gid
        except (ValueError, TypeError):
            pass

        s = str(raw_group).strip().lower()
        if not s:
            return None
        for gid, grp in self.groups_by_id.items():
            if grp["name"].lower() == s:
                return int(gid)
        return None

    @staticmethod
    def _compute_display_name(rec):
        custom = (rec.get("custom_name") or "").strip()
        if custom:
            return custom
        auto_h = (rec.get("auto_hostname") or "").strip()
        if auto_h:
            return auto_h
        return (rec.get("last_ip") or rec.get("mac_address") or "Unknown").strip()

    def _register_ip_for_mac_locked(self, mac, raw_ip):
        norm_ip = normalize_ip(raw_ip)
        if not mac or not norm_ip:
            return
        previous_mac = self.by_ip.get(norm_ip)
        self.by_ip[norm_ip] = mac
        ip_set = self.ips_by_mac.setdefault(mac, set())
        ip_set.add(norm_ip)
        if previous_mac and previous_mac != mac:
            self._release_ip_locked(previous_mac, mac, norm_ip)
        if mac in self.compiled_client_policies:
            self.compiled_client_policies[norm_ip] = self.compiled_client_policies[mac]
        rec = self.by_mac.get(mac)
        if rec:
            if ":" not in norm_ip or not rec.get("last_ip"):
                rec["last_ip"] = norm_ip
            rec["ips"] = _sort_device_ips(ip_set)

    def _release_ip_locked(self, previous_mac, new_mac, norm_ip):
        """
        Detaches an address that now belongs to `new_mac` from the record that held it,
        so that record's label and service blocks do not follow the address.
        """
        ip_set = self.ips_by_mac.get(previous_mac)
        if ip_set is not None:
            ip_set.discard(norm_ip)
        rec = self.by_mac.get(previous_mac)
        if rec:
            if normalize_ip(rec.get("last_ip") or "") == norm_ip:
                remaining = _sort_device_ips(ip_set)
                rec["last_ip"] = remaining[0] if remaining else ""
                # Save it, or a restart could hand the address back to this record.
                if not previous_mac.startswith("ip:"):
                    threading.Thread(
                        target=self._save_released_ip,
                        args=(previous_mac, norm_ip, rec["last_ip"]),
                        daemon=True,
                    ).start()
            rec["ips"] = _sort_device_ips(ip_set)
            rec["display_name"] = self._compute_display_name(rec)
        # Saving a device's services also mirrors them under its addresses. Drop the
        # mirror for this one. A synthetic "ip:" record is the same device being
        # identified, so its rules are left for the caller to move.
        if not previous_mac.startswith("ip:"):
            owned = self.client_blocked_services.get(previous_mac)
            for key in (norm_ip, f"ip:{norm_ip}"):
                if self.client_blocked_services.get(key) == owned:
                    self.client_blocked_services.pop(key, None)
        self.compiled_client_policies.pop(norm_ip, None)
        self._rebuild_compiled_client_policies_locked()
        if rec:
            self._decorate_client_groups_locked(rec)

    def _save_released_ip(self, mac, released_ip, replacement_ip):
        # Change only a row still holding the released address: this runs late in a
        # background thread and must not overwrite a newer save of the same device.
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("UPDATE clients SET last_ip = ? WHERE mac_address = ? AND last_ip = ?",
                                 (replacement_ip, mac, released_ip))
        except Exception as e:
            logger.error("Failed saving released address for %s: %s", mac, e)

    def _rebuild_compiled_policies_locked(self):
        compiled = {}
        for gid, grp in self.groups_by_id.items():
            int_gid = int(gid)
            gname = grp["name"]
            block_all = bool(int(grp.get("block_all_access") or 0))
            svc_ids = self._effective_group_services_locked(int_gid)

            exact_map = {}
            suffix_list = []
            for sid in sorted(svc_ids):
                svc = SERVICES_BY_ID.get(sid)
                if not svc:
                    continue
                sname = svc["name"]
                for dom in svc["domains"]:
                    clean_d = dom.lower().strip().rstrip(".")
                    if clean_d:
                        exact_map[clean_d] = sname
                        suffix_list.append(("." + clean_d, sname))

            compiled[int_gid] = {
                "id": int_gid,
                "name": gname,
                "block_all": block_all,
                "exact_domains": exact_map,
                "suffixes": tuple(suffix_list),
            }
        self.compiled_group_policies = compiled

    def _effective_group_services_locked(self, gid):
        effective = set(self.group_blocked_services.get(int(gid), set()))
        for sid, blocked in self.timed_group_service_overrides.get(int(gid), {}).items():
            if blocked:
                effective.add(sid)
            else:
                effective.discard(sid)
        return effective

    def set_timed_service_overlays(self, group_overrides, client_overrides):
        """Atomically publish scheduler-computed service policy overlays to lookup tables."""
        with self._lock:
            self.timed_group_service_overrides = {
                int(gid): dict(rules) for gid, rules in (group_overrides or {}).items()
            }
            self.timed_client_service_overrides = {
                str(key).lower(): dict(rules) for key, rules in (client_overrides or {}).items()
            }
            self._rebuild_compiled_policies_locked()
            self._rebuild_compiled_client_policies_locked()
            for rec in self.by_mac.values():
                self._decorate_client_groups_locked(rec)

    def _compute_group_blocked_services_map_locked(self, group_ids):
        """
        Returns a dict mapping `service_id -> group_name` for every service blocked by
        any group in `group_ids` (prioritizing custom groups over the built-in 'All' group).
        """
        resolved_gids = []
        for raw_g in (group_ids or [self.all_group_id]):
            gid = self.resolve_group_id_locked(raw_g)
            if gid is not None:
                resolved_gids.append(gid)
        if not resolved_gids:
            resolved_gids = [self.all_group_id]

        resolved_gids.sort(key=lambda x: (1 if x == self.all_group_id else 0, x))
        inherited = {}
        for gid in resolved_gids:
            gname = self.groups_by_id.get(gid, {}).get("name") or ("All" if gid == 1 else f"Group #{gid}")
            for sid in sorted(self._effective_group_services_locked(gid)):
                if sid in SERVICES_BY_ID and sid not in inherited:
                    inherited[sid] = gname
        return inherited

    def _rebuild_compiled_client_policies_locked(self):
        """
        Compiles O(1) in-memory domain/suffix lookup tables for per-client blocked services,
        keyed by canonical client key, MAC address, and every merged IPv4/IPv6 address.
        """
        # Build O(1) lookup dictionary keyed by client key, MAC, and IP.
        compiled_clients = {}
        policy_keys = set(self.client_blocked_services) | set(self.timed_client_service_overrides)
        for raw_key in policy_keys:
            svc_ids = self.client_blocked_services.get(raw_key, set())
            overlays = self.timed_client_service_overrides.get(str(raw_key).lower(), {})
            effective_ids = set(svc_ids or set())
            for sid, blocked in overlays.items():
                if blocked:
                    effective_ids.add(sid)
                else:
                    effective_ids.discard(sid)
            valid_ids = sorted(s for s in effective_ids if s in SERVICES_BY_ID)
            exact_map = {}
            suffix_map = {}
            suffix_list = []
            for sid in valid_ids:
                svc = SERVICES_BY_ID[sid]
                sname = svc["name"]
                for dom in svc["domains"]:
                    clean_d = dom.lower().strip().rstrip(".")
                    if clean_d:
                        exact_map[clean_d] = sname
                        suffix_map[clean_d] = sname
                        suffix_list.append(("." + clean_d, sname))

            excluded_exact = {}
            excluded_suffixes = []
            for sid, blocked in overlays.items():
                if blocked or sid not in SERVICES_BY_ID:
                    continue
                for dom in SERVICES_BY_ID[sid]["domains"]:
                    clean_d = dom.lower().strip().rstrip(".")
                    if clean_d:
                        excluded_exact[clean_d] = sid
                        excluded_suffixes.append("." + clean_d)

            if not valid_ids and not excluded_exact:
                continue

            pol_obj = {
                "service_ids": tuple(valid_ids),
                "exact_domains": exact_map,
                "suffix_map": suffix_map,
                "suffixes": tuple(suffix_list),
                "excluded_service_domains": excluded_exact,
                "excluded_service_suffixes": tuple(excluded_suffixes),
            }
            compiled_clients[raw_key] = pol_obj
            norm_k = normalize_ip(raw_key[3:] if raw_key.startswith("ip:") else raw_key)
            if norm_k:
                compiled_clients[norm_k] = pol_obj

        for mac, rec in self.by_mac.items():
            svc_ids = set(self.client_blocked_services.get(mac, set()))
            for sid, blocked in self.timed_client_service_overrides.get(str(mac).lower(), {}).items():
                if blocked:
                    svc_ids.add(sid)
                else:
                    svc_ids.discard(sid)
            mac_overlay = self.timed_client_service_overrides.get(str(mac).lower(), {})
            if not svc_ids and not mac_overlay:
                continue
            pol_obj = compiled_clients.get(mac) or {"service_ids": (), "exact_domains": {}, "suffixes": (),
                "excluded_service_domains": {}, "excluded_service_suffixes": ()}
            disp = self._compute_display_name(rec)
            ckey = canonical_client_key(disp, rec.get("last_ip") or mac)
            if ckey:
                compiled_clients[ckey] = pol_obj
            for ip in self.ips_by_mac.get(mac, set()):
                nip = normalize_ip(ip)
                if nip:
                    compiled_clients[nip] = pol_obj
            if rec.get("last_ip"):
                nip = normalize_ip(rec["last_ip"])
                if nip:
                    compiled_clients[nip] = pol_obj

        self.compiled_client_policies = compiled_clients

    def _decorate_client_groups_locked(self, rec):
        mac = rec.get("mac_address")
        raw_gids = self.member_groups.get(mac)
        valid_gids = {int(gid) for gid in (raw_gids or set()) if int(gid) in self.groups_by_id}
        if not valid_gids:
            valid_gids = {self.all_group_id}
            if mac:
                self.member_groups[mac] = set(valid_gids)

        group_objs = []
        for gid in valid_gids:
            g = self.groups_by_id[gid]
            group_objs.append({
                "id": int(gid),
                "name": g["name"],
                "is_builtin": int(bool(g.get("is_builtin") or gid == self.all_group_id)),
            })
        group_objs.sort(key=lambda g: (0 if g["is_builtin"] else 1, g["name"].lower()))

        rec["group_ids"] = [g["id"] for g in group_objs]
        rec["custom_group_ids"] = [g["id"] for g in group_objs if not g["is_builtin"]]
        rec["groups"] = group_objs
        rec["group_names"] = [g["name"] for g in group_objs]
        ip_set = self.ips_by_mac.get(mac, set())
        if rec.get("last_ip"):
            ip_set = set(ip_set) | {normalize_ip(rec["last_ip"])}
        rec["ips"] = _sort_device_ips(ip_set)

        disp = self._compute_display_name(rec)
        ckey = canonical_client_key(disp, rec.get("last_ip") or mac or "")
        direct_svcs = set(self.client_blocked_services.get(mac, set()))
        if ckey and ckey in self.client_blocked_services:
            direct_svcs |= self.client_blocked_services[ckey]
        for ip in rec["ips"]:
            if ip in self.client_blocked_services:
                direct_svcs |= self.client_blocked_services[ip]
            if f"ip:{ip}" in self.client_blocked_services:
                direct_svcs |= self.client_blocked_services[f"ip:{ip}"]

        for sid, blocked in self.timed_client_service_overrides.get(str(mac or "").lower(), {}).items():
            if blocked:
                direct_svcs.add(sid)
            else:
                direct_svcs.discard(sid)

        clean_direct = sorted(s for s in direct_svcs if s in SERVICES_BY_ID)
        inherited_map = self._compute_group_blocked_services_map_locked(rec["group_ids"])
        client_overlays = self.timed_client_service_overrides.get(str(mac or "").lower(), {})
        for sid, blocked in client_overlays.items():
            if not blocked:
                inherited_map.pop(sid, None)
        rec["blocked_service_ids"] = clean_direct
        rec["group_blocked_services_map"] = inherited_map
        rec["effective_blocked_service_ids"] = sorted(set(clean_direct) | set(inherited_map.keys()))
        return rec

    def _load_from_db(self):
        now = time.time()
        with closing(self._get_conn()) as conn:
            g_rows = conn.execute(
                "SELECT id, name, COALESCE(description, '') AS description, "
                "COALESCE(is_builtin, 0) AS is_builtin, COALESCE(block_all_access, 0) AS block_all_access "
                "FROM client_groups ORDER BY is_builtin DESC, LOWER(name) ASC"
            ).fetchall()
            m_rows = conn.execute(
                "SELECT mac_address, group_id FROM client_group_members"
            ).fetchall()
            s_rows = conn.execute(
                "SELECT group_id, service_id FROM group_blocked_services"
            ).fetchall()
            cs_rows_cache = conn.execute(
                "SELECT client_key, service_id FROM client_blocked_services"
            ).fetchall()
            rows = conn.execute(
                "SELECT mac_address, last_ip, auto_hostname, custom_name, first_seen, last_seen "
                "FROM clients ORDER BY last_seen ASC"
            ).fetchall()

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
            hist_rows = conn.execute(
                "SELECT client_ip, MIN(timestamp) AS first_ts, MAX(timestamp) AS last_ts "
                "FROM query_history WHERE client_ip IS NOT NULL AND client_ip != '' "
                "AND timestamp IS NOT NULL AND timestamp >= ? GROUP BY client_ip",
                (now - CLIENT_DORMANT_AFTER_SECONDS,)
            ).fetchall()

        cs_rows_shield = []
        try:
            with closing(self._get_shield_conn()) as sconn:
                sconn.execute("""
                    CREATE TABLE IF NOT EXISTS client_blocked_services (
                        client_key TEXT NOT NULL,
                        service_id TEXT NOT NULL,
                        PRIMARY KEY (client_key, service_id)
                    )
                """)
                cs_rows_shield = sconn.execute(
                    "SELECT client_key, service_id FROM client_blocked_services"
                ).fetchall()
        except Exception as e:
            logger.debug("Could not read client_blocked_services from shield.db: %s", e)

        missing_membership_macs = []

        with self._lock:
            self.groups_by_id.clear()
            for gr in g_rows:
                gd = dict(gr)
                gid = int(gd["id"])
                gd["id"] = gid
                gd["is_builtin"] = int(gd["is_builtin"])
                gd["block_all_access"] = int(gd.get("block_all_access") or 0)
                self.groups_by_id[gid] = gd
                if gd["name"].lower() == "all" or gd["is_builtin"] == 1:
                    self.all_group_id = gid

            self.group_blocked_services.clear()
            for sr in s_rows:
                gid = self.resolve_group_id_locked(sr["group_id"])
                sid = (sr["service_id"] or "").strip().lower()
                if gid is not None and sid in SERVICES_BY_ID:
                    self.group_blocked_services.setdefault(gid, set()).add(sid)

            self._rebuild_compiled_policies_locked()

            self.client_blocked_services.clear()
            for csr in list(cs_rows_cache) + list(cs_rows_shield):
                ckey = (csr["client_key"] or "").strip().lower()
                sid = (csr["service_id"] or "").strip().lower()
                if ckey and sid in SERVICES_BY_ID:
                    self.client_blocked_services.setdefault(ckey, set()).add(sid)

            self.member_groups.clear()
            for mr in m_rows:
                mac = (mr["mac_address"] or "").strip()
                gid = self.resolve_group_id_locked(mr["group_id"])
                if mac and gid is not None:
                    self.member_groups.setdefault(mac, set()).add(gid)

            for r in rows:
                d = dict(r)
                mac = d["mac_address"]
                norm_last_ip = normalize_ip(d.get("last_ip") or "")
                d["last_ip"] = norm_last_ip
                if not self.member_groups.get(mac):
                    self.member_groups[mac] = {self.all_group_id}
                    missing_membership_macs.append(mac)
                if norm_last_ip:
                    self._register_ip_for_mac_locked(mac, norm_last_ip)
                d["display_name"] = self._compute_display_name(d)
                self._decorate_client_groups_locked(d)
                self.by_mac[mac] = d

            new_seeds = []
            for hr in hist_rows:
                ip = normalize_ip(hr["client_ip"] or "")
                if not ip or ip in self.by_ip:
                    continue
                syn_mac = f"ip:{ip}"
                first_ts = float(hr["first_ts"] or now)
                last_ts = float(hr["last_ts"] or now)
                if not self.member_groups.get(syn_mac):
                    self.member_groups[syn_mac] = {self.all_group_id}
                    missing_membership_macs.append(syn_mac)
                self._register_ip_for_mac_locked(syn_mac, ip)
                rec = {
                    "mac_address": syn_mac,
                    "last_ip": ip,
                    "auto_hostname": "localhost" if ip in ("127.0.0.1", "::1") else "",
                    "custom_name": "",
                    "first_seen": first_ts,
                    "last_seen": last_ts,
                }
                rec["display_name"] = self._compute_display_name(rec)
                self._decorate_client_groups_locked(rec)
                self.by_mac[syn_mac] = rec
                self._pending_ips.add(ip)
                new_seeds.append(rec)

            self._rebuild_compiled_client_policies_locked()
            for rec in self.by_mac.values():
                self._decorate_client_groups_locked(rec)

        if missing_membership_macs or new_seeds:
            try:
                with closing(self._get_conn()) as conn:
                    with conn:
                        if missing_membership_macs:
                            conn.executemany(
                                "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) VALUES (?, ?)",
                                [(m, self.all_group_id) for m in missing_membership_macs]
                            )
                        if new_seeds:
                            conn.executemany(
                                "INSERT OR IGNORE INTO clients (mac_address, last_ip, auto_hostname, custom_name, first_seen, last_seen) "
                                "VALUES (?, ?, ?, ?, ?, ?)",
                                [
                                    (
                                        r["mac_address"],
                                        r.get("last_ip") or "",
                                        r.get("auto_hostname") or "",
                                        r.get("custom_name") or "",
                                        float(r.get("first_seen") or now),
                                        float(r.get("last_seen") or now),
                                    )
                                    for r in new_seeds
                                ]
                            )
            except Exception as e:
                logger.error("Failed seeding initial clients/memberships: %s", e)

    def _persist_records_batch(self, records, deleted_macs=None, merged_mac_pairs=None, new_default_macs=None):
        if not records and not deleted_macs and not merged_mac_pairs and not new_default_macs:
            return
        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    if merged_mac_pairs:
                        for syn_mac, real_mac in merged_mac_pairs:
                            conn.execute(
                                "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) "
                                "SELECT ?, group_id FROM client_group_members WHERE mac_address = ?",
                                (real_mac, syn_mac)
                            )
                            conn.execute(
                                "DELETE FROM client_group_members WHERE mac_address = ?",
                                (syn_mac,)
                            )
                            real_gids = self.member_groups.get(real_mac, set())
                            if real_gids and self.all_group_id not in real_gids:
                                conn.execute(
                                    "DELETE FROM client_group_members WHERE mac_address = ? AND group_id = ?",
                                    (real_mac, self.all_group_id)
                                )
                    if new_default_macs:
                        conn.executemany(
                            "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) VALUES (?, ?)",
                            [(m, self.all_group_id) for m in new_default_macs]
                        )
                    if deleted_macs:
                        conn.executemany(
                            "DELETE FROM clients WHERE mac_address = ?",
                            [(m,) for m in deleted_macs]
                        )
                    if records:
                        conn.executemany(
                            """
                            INSERT INTO clients (mac_address, last_ip, auto_hostname, custom_name, first_seen, last_seen)
                            VALUES (?, ?, ?, ?, ?, ?)
                            ON CONFLICT(mac_address) DO UPDATE SET
                                last_ip = excluded.last_ip,
                                auto_hostname = CASE
                                    WHEN excluded.auto_hostname IS NOT NULL AND excluded.auto_hostname != ''
                                    THEN excluded.auto_hostname
                                    ELSE clients.auto_hostname
                                END,
                                custom_name = CASE
                                    WHEN excluded.custom_name IS NOT NULL
                                    THEN excluded.custom_name
                                    ELSE clients.custom_name
                                END,
                                first_seen = MIN(clients.first_seen, excluded.first_seen),
                                last_seen = MAX(clients.last_seen, excluded.last_seen)
                            """,
                            [
                                (
                                    r["mac_address"],
                                    r.get("last_ip") or "",
                                    r.get("auto_hostname") or "",
                                    r.get("custom_name") or "",
                                    float(r.get("first_seen") or time.time()),
                                    float(r.get("last_seen") or time.time()),
                                )
                                for r in records
                            ]
                        )
        except Exception as e:
            logger.error("Failed to persist client records to SQLite: %s", e)

    def _touch_client_locked(self, ip, now):
        mac = self.by_ip.get(ip)
        if mac and mac in self.by_mac:
            # Existing by_ip/IP-set relationships are already registered. Avoid
            # re-normalizing the address and rebuilding/sorting that set per query.
            self.by_mac[mac]["last_seen"] = now
            if mac.startswith("ip:"):
                self._pending_ips.add(ip)
            return

        syn_mac = f"ip:{ip}"
        auto_h = "localhost" if ip in ("127.0.0.1", "::1") else ""
        if not self.member_groups.get(syn_mac):
            self.member_groups[syn_mac] = {self.all_group_id}
        self._register_ip_for_mac_locked(syn_mac, ip)
        rec = {
            "mac_address": syn_mac,
            "last_ip": ip,
            "auto_hostname": auto_h,
            "custom_name": "",
            "first_seen": now,
            "last_seen": now,
        }
        rec["display_name"] = self._compute_display_name(rec)
        self._decorate_client_groups_locked(rec)
        self.by_mac[syn_mac] = rec
        self._pending_ips.add(ip)

    def touch_client(self, client_ip, normalized=False):
        ip = str(client_ip or "").strip() if normalized else normalize_ip(client_ip)
        if not ip:
            return
        with self._lock:
            self._touch_client_locked(ip, time.time())

    def record_ptr_hostname(self, client_ip, hostname):
        """
        Records a resolved PTR hostname (from Conditional Forwarding or background PTR discovery)
        and links any synthetic IPv6/IPv4 client records sharing the exact same hostname to the
        canonical device record so dual-stack devices never split in Client Activity.
        """
        ip = normalize_ip(client_ip)
        clean_h = (hostname or "").strip().rstrip(".")
        if not ip or not clean_h:
            return
        with self._lock:
            mac = self.by_ip.get(ip)
            if not mac:
                self.touch_client(ip)
                mac = self.by_ip.get(ip)
            rec = self.by_mac.get(mac) if mac else None
            if not rec:
                return
            rec["auto_hostname"] = clean_h
            rec["display_name"] = self._compute_display_name(rec)
            self._register_ip_for_mac_locked(mac, ip)

            # Check if another hardware-MAC record already owns this exact hostname (case-insensitive)
            target_key = clean_h.lower()
            canonical_mac = mac
            if mac.startswith("ip:"):
                for other_mac, other_rec in self.by_mac.items():
                    if not other_mac.startswith("ip:"):
                        other_disp = self._compute_display_name(other_rec).strip().lower()
                        other_auto = (other_rec.get("auto_hostname") or "").strip().lower()
                        if target_key in (other_disp, other_auto):
                            canonical_mac = other_mac
                            break

            if canonical_mac != mac and canonical_mac in self.by_mac:
                # Merge synthetic IP record into the canonical hardware-MAC device
                crec = self.by_mac[canonical_mac]
                crec["first_seen"] = min(crec["first_seen"], rec["first_seen"])
                crec["last_seen"] = max(crec["last_seen"], rec["last_seen"])
                for moved_ip in list(self.ips_by_mac.pop(mac, {ip})):
                    self._register_ip_for_mac_locked(canonical_mac, moved_ip)
                syn_svcs = self.client_blocked_services.pop(mac, set())
                if syn_svcs:
                    self.client_blocked_services.setdefault(canonical_mac, set()).update(syn_svcs)
                self.by_mac.pop(mac, None)
                self.member_groups.pop(mac, None)
                self._rebuild_compiled_client_policies_locked()
                self._decorate_client_groups_locked(crec)
                snapshot = dict(crec)
                deleted = {mac}
            else:
                self._rebuild_compiled_client_policies_locked()
                self._decorate_client_groups_locked(rec)
                snapshot = dict(rec)
                deleted = None

        threading.Thread(
            target=self._persist_records_batch,
            args=([snapshot], deleted),
            daemon=True
        ).start()

    def get_client_groups_for_ip(self, client_ip):
        ip = normalize_ip(client_ip)
        with self._lock:
            mac = self.by_ip.get(ip)
            assigned = set()
            if mac and mac in self.member_groups:
                assigned |= self.member_groups[mac]
            syn_key = f"ip:{ip}"
            if syn_key in self.member_groups and syn_key != mac:
                syn_gids = self.member_groups[syn_key]
                if syn_gids - {self.all_group_id}:
                    assigned = (assigned - {self.all_group_id}) | (syn_gids - {self.all_group_id})
                elif not assigned:
                    assigned |= syn_gids

            valid_gids = {int(gid) for gid in assigned if int(gid) in self.groups_by_id}
            if not valid_gids:
                valid_gids = {self.all_group_id}
            gnames = {self.groups_by_id[gid]["name"].lower() for gid in valid_gids if gid in self.groups_by_id}
            return valid_gids, gnames

    def get_client_group_context_for_ip(self, client_ip):
        """Single-lock resolution of `(valid_group_ids, group_names_by_id)` for the DNS hot path."""
        ip = normalize_ip(client_ip)
        with self._lock:
            return self._get_client_group_context_for_ip_locked(ip)

    def touch_client_and_get_group_context_for_ip(self, client_ip, normalized=False):
        """Update last-seen and resolve groups under one lock for DNS queries."""
        ip = str(client_ip or "").strip() if normalized else normalize_ip(client_ip)
        now = time.time()
        with self._lock:
            if ip:
                self._touch_client_locked(ip, now)
            return self._get_client_group_context_for_ip_locked(ip)

    def _get_client_group_context_for_ip_locked(self, ip):
        mac = self.by_ip.get(ip) if ip else None
        assigned = set()
        if mac and mac in self.member_groups:
            assigned |= self.member_groups[mac]
        syn_key = f"ip:{ip}"
        if syn_key in self.member_groups and syn_key != mac:
            syn_gids = self.member_groups[syn_key]
            if syn_gids - {self.all_group_id}:
                assigned = (assigned - {self.all_group_id}) | (syn_gids - {self.all_group_id})
            elif not assigned:
                assigned |= syn_gids

        valid_gids = {int(gid) for gid in assigned if int(gid) in self.groups_by_id}
        if not valid_gids:
            valid_gids = {self.all_group_id}
        group_names_by_id = {
            int(gid): self.groups_by_id[gid]["name"]
            for gid in valid_gids
            if gid in self.groups_by_id
        }
        return valid_gids, group_names_by_id

    def check_killswitch_for_groups(self, active_group_ids):
        with self._lock:
            resolved_gids = []
            for raw_g in (active_group_ids or [self.all_group_id]):
                gid = self.resolve_group_id_locked(raw_g)
                if gid is not None:
                    resolved_gids.append(gid)
            if not resolved_gids:
                resolved_gids = [self.all_group_id]

            resolved_gids.sort(key=lambda x: (1 if x == self.all_group_id else 0, x))
            for gid in resolved_gids:
                pol = self.compiled_group_policies.get(gid)
                if pol and pol.get("block_all"):
                    return True, pol["name"]
                grp = self.groups_by_id.get(gid)
                if grp and bool(int(grp.get("block_all_access") or 0)):
                    return True, grp["name"]
        return False, None

    def match_blocked_service_for_groups(self, domain, active_group_ids):
        clean_dom = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        if not clean_dom:
            return None, None

        with self._lock:
            resolved_gids = []
            for raw_g in (active_group_ids or [self.all_group_id]):
                gid = self.resolve_group_id_locked(raw_g)
                if gid is not None:
                    resolved_gids.append(gid)
            if not resolved_gids:
                resolved_gids = [self.all_group_id]

            resolved_gids.sort(key=lambda x: (1 if x == self.all_group_id else 0, x))
            parent_labels = []
            dot_idx = clean_dom.find(".")
            while dot_idx != -1:
                parent_labels.append(clean_dom[dot_idx + 1:])
                dot_idx = clean_dom.find(".", dot_idx + 1)

            for gid in resolved_gids:
                pol = self.compiled_group_policies.get(gid)
                if not pol:
                    continue
                exact_hit = pol["exact_domains"].get(clean_dom)
                if exact_hit:
                    return exact_hit, pol["name"]
                smap = pol.get("suffix_map")
                if smap is not None:
                    for parent in parent_labels:
                        hit = smap.get(parent)
                        if hit:
                            return hit, pol["name"]
                else:
                    for dot_suf, sname in pol["suffixes"]:
                        if clean_dom.endswith(dot_suf):
                            return sname, pol["name"]
        return None, None

    def match_blocked_service_for_client(self, domain, client_ip):
        """
        O(1) in-memory lookup checking whether `domain` matches a per-client blocked service
        for `client_ip` (including any merged IPv4/IPv6 address or canonical identity).
        """
        clean_dom = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        if not clean_dom or not client_ip:
            return None
        norm_ip = normalize_ip(client_ip)
        with self._lock:
            pol = self.compiled_client_policies.get(norm_ip)
            if not pol:
                mac = self.by_ip.get(norm_ip)
                if mac:
                    pol = self.compiled_client_policies.get(mac)
            if not pol:
                return None
            exact_hit = pol["exact_domains"].get(clean_dom)
            if exact_hit:
                return exact_hit
            smap = pol.get("suffix_map")
            if smap is not None:
                dot_idx = clean_dom.find(".")
                while dot_idx != -1:
                    hit = smap.get(clean_dom[dot_idx + 1:])
                    if hit:
                        return hit
                    dot_idx = clean_dom.find(".", dot_idx + 1)
            else:
                for dot_suf, sname in pol["suffixes"]:
                    if clean_dom.endswith(dot_suf):
                        return sname
        return None

    def match_blocked_service(self, domain, client_ip, active_group_ids=None):
        """
        Evaluates both Group-level and Client-level blocked services in O(1) RAM.
        Returns `(service_name, scope_label)` or `(None, None)`.
        """
        c_svc = self.match_blocked_service_for_client(domain, client_ip)
        if c_svc:
            return c_svc, "Client"
        clean_dom = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        norm_ip = normalize_ip(client_ip)
        with self._lock:
            pol = self.compiled_client_policies.get(norm_ip)
            if not pol:
                mac = self.by_ip.get(norm_ip)
                if mac:
                    pol = self.compiled_client_policies.get(mac)
            if pol and (clean_dom in pol.get("excluded_service_domains", {})
                    or any(clean_dom.endswith(suffix) for suffix in pol.get("excluded_service_suffixes", ()))):
                return None, None
        svc_name, grp_name = self.match_blocked_service_for_groups(domain, active_group_ids)
        if svc_name:
            return svc_name, grp_name
        return None, None

    def _persist_client_services_sync(self, keys_to_replace, service_ids, primary_key):
        rows = [(primary_key, sid) for sid in sorted(service_ids) if sid in SERVICES_BY_ID]
        clean_keys = [k for k in sorted(set(keys_to_replace)) if k]
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("""
                        CREATE TABLE IF NOT EXISTS client_blocked_services (
                            client_key TEXT NOT NULL,
                            service_id TEXT NOT NULL,
                            PRIMARY KEY (client_key, service_id)
                        )
                    """)
                    if clean_keys:
                        sconn.executemany(
                            "DELETE FROM client_blocked_services WHERE LOWER(client_key) = ?",
                            [(k.lower(),) for k in clean_keys]
                        )
                    if rows:
                        sconn.executemany(
                            "INSERT OR IGNORE INTO client_blocked_services (client_key, service_id) VALUES (?, ?)",
                            rows
                        )
        except Exception as e:
            logger.error("Failed persisting client_blocked_services to shield.db: %s", e)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS client_blocked_services (
                            client_key TEXT NOT NULL,
                            service_id TEXT NOT NULL,
                            PRIMARY KEY (client_key, service_id)
                        )
                    """)
                    if clean_keys:
                        conn.executemany(
                            "DELETE FROM client_blocked_services WHERE LOWER(client_key) = ?",
                            [(k.lower(),) for k in clean_keys]
                        )
                    if rows:
                        conn.executemany(
                            "INSERT OR IGNORE INTO client_blocked_services (client_key, service_id) VALUES (?, ?)",
                            rows
                        )
        except Exception as e:
            logger.error("Failed persisting client_blocked_services to cache.db: %s", e)

    def _schedule_async_client_services_write(self, keys_to_replace, service_ids, primary_key):
        try:
            loop = asyncio.get_running_loop()
            loop.create_task(
                asyncio.to_thread(self._persist_client_services_sync, keys_to_replace, service_ids, primary_key)
            )
        except RuntimeError:
            threading.Thread(
                target=lambda: asyncio.run(
                    asyncio.to_thread(self._persist_client_services_sync, keys_to_replace, service_ids, primary_key)
                ),
                daemon=True
            ).start()

    def _apply_client_service_update_locked(self, identifier, service_id=None, blocked=None, blocked_service_ids=None):
        target_mac = self._resolve_target_mac_locked(identifier)
        if not target_mac:
            return False, "Client not found", None, None, None

        rec = self.by_mac[target_mac]
        self._decorate_client_groups_locked(rec)
        disp = self._compute_display_name(rec)
        ckey = canonical_client_key(disp, rec.get("last_ip") or target_mac)
        inherited_map = rec.get("group_blocked_services_map") or {}

        cur_set = set(rec.get("blocked_service_ids") or [])

        if blocked_service_ids is not None:
            cur_set = {
                str(s).strip().lower()
                for s in blocked_service_ids
                if str(s).strip().lower() in SERVICES_BY_ID
            }
        elif service_id is not None:
            sid = str(service_id).strip().lower()
            if sid not in SERVICES_BY_ID:
                return False, f"Unknown service_id '{sid}'", None, None, None

            want_block = (sid not in cur_set) if blocked is None else bool(blocked)
            if not want_block and sid in inherited_map:
                grp_name = inherited_map[sid]
                svc_label = SERVICES_BY_ID[sid]["name"]
                return (
                    False,
                    f"{svc_label} is locked by group '{grp_name}' and cannot be unchecked at the client level",
                    None,
                    None,
                    None,
                )

            if want_block:
                cur_set.add(sid)
            else:
                cur_set.discard(sid)

        keys_to_sync = {target_mac.lower()}
        if ckey:
            keys_to_sync.add(ckey.lower())
        for ip in rec.get("ips") or []:
            nip = normalize_ip(ip)
            if nip:
                keys_to_sync.add(nip)
                keys_to_sync.add(f"ip:{nip}")

        for other_mac, other_rec in self.by_mac.items():
            other_disp = self._compute_display_name(other_rec)
            other_ckey = canonical_client_key(other_disp, other_rec.get("last_ip") or other_mac)
            if other_mac == target_mac or (ckey and other_ckey == ckey):
                keys_to_sync.add(other_mac.lower())
                if cur_set:
                    self.client_blocked_services[other_mac] = set(cur_set)
                else:
                    self.client_blocked_services.pop(other_mac, None)

        for k in list(keys_to_sync):
            if cur_set:
                self.client_blocked_services[k] = set(cur_set)
            else:
                self.client_blocked_services.pop(k, None)

        self._rebuild_compiled_client_policies_locked()
        for other_rec in self.by_mac.values():
            self._decorate_client_groups_locked(other_rec)

        snapshot = dict(self.by_mac[target_mac])
        snapshot["display_name"] = self._compute_display_name(snapshot)
        snapshot["canonical_key"] = canonical_client_key(snapshot["display_name"], snapshot.get("last_ip") or target_mac)
        snapshot["is_active"] = bool((time.time() - float(snapshot.get("last_seen") or 0)) <= 900.0)
        return True, snapshot, keys_to_sync, set(cur_set), target_mac.lower()

    def update_client_services(self, identifier, service_id=None, blocked=None, blocked_service_ids=None):
        with self._lock:
            ok, res, keys_to_sync, cur_set, primary_key = self._apply_client_service_update_locked(
                identifier,
                service_id=service_id,
                blocked=blocked,
                blocked_service_ids=blocked_service_ids,
            )
            if not ok:
                return False, res

        self._schedule_async_client_services_write(keys_to_sync, cur_set, primary_key)
        logger.info("Updated Client '%s' blocked services -> %s", primary_key, sorted(cur_set))
        return True, res

    async def update_client_services_async(self, identifier, service_id=None, blocked=None, blocked_service_ids=None):
        with self._lock:
            ok, res, keys_to_sync, cur_set, primary_key = self._apply_client_service_update_locked(
                identifier,
                service_id=service_id,
                blocked=blocked,
                blocked_service_ids=blocked_service_ids,
            )
            if not ok:
                return False, res

        await asyncio.to_thread(self._persist_client_services_sync, keys_to_sync, cur_set, primary_key)
        logger.info("Updated Client '%s' blocked services (async) -> %s", primary_key, sorted(cur_set))
        return True, res

    # ---- Group Service & DNS Lock Policy Methods ----
    def set_group_killswitch(self, group_id, enabled):
        with self._lock:
            gid = self.resolve_group_id_locked(group_id)
            if gid is None:
                return False, f"Group '{group_id}' not found"
            en_int = 1 if enabled else 0

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(
                        "UPDATE client_groups SET block_all_access = ? WHERE id = ?",
                        (en_int, gid)
                    )
        except Exception as e:
            return False, str(e)

        with self._lock:
            self.groups_by_id[gid]["block_all_access"] = en_int
            self._rebuild_compiled_policies_locked()
            gname = self.groups_by_id[gid]["name"]

        logger.info("Group '%s' (id=%d) Block All Access DNS Lock -> %s", gname, gid, "ON" if en_int else "OFF")
        return True, self.groups_by_id[gid]

    def update_group_services(self, group_id, service_id=None, blocked=None, blocked_service_ids=None):
        with self._lock:
            gid = self.resolve_group_id_locked(group_id)
            if gid is None:
                return False, f"Group '{group_id}' not found"
            cur_set = set(self.group_blocked_services.get(gid, set()))

            if blocked_service_ids is not None:
                cur_set = {
                    str(s).strip().lower()
                    for s in blocked_service_ids
                    if str(s).strip().lower() in SERVICES_BY_ID
                }
            elif service_id is not None:
                sid = str(service_id).strip().lower()
                if sid not in SERVICES_BY_ID:
                    return False, f"Unknown service_id '{sid}'"
                if blocked is None:
                    if sid in cur_set:
                        cur_set.remove(sid)
                    else:
                        cur_set.add(sid)
                elif bool(blocked):
                    cur_set.add(sid)
                else:
                    cur_set.discard(sid)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("DELETE FROM group_blocked_services WHERE group_id = ?", (gid,))
                    if cur_set:
                        conn.executemany(
                            "INSERT OR IGNORE INTO group_blocked_services (group_id, service_id) VALUES (?, ?)",
                            [(gid, sid) for sid in sorted(cur_set)]
                        )
        except Exception as e:
            return False, str(e)

        with self._lock:
            self.group_blocked_services[gid] = cur_set
            self._rebuild_compiled_policies_locked()
            for rec in self.by_mac.values():
                self._decorate_client_groups_locked(rec)
            gname = self.groups_by_id[gid]["name"]

        logger.info("Updated Group '%s' (id=%d) blocked services -> %s", gname, gid, sorted(cur_set))
        return True, sorted(cur_set)

    @staticmethod
    def read_system_arp_table():
        ip_to_mac = {}
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip = normalize_ip(parts[0])
                            flags = parts[2].strip()
                            mac = normalize_mac(parts[3].strip())
                            if ip and mac and flags != "0x0":
                                ip_to_mac[ip] = mac
            except Exception as e:
                logger.debug("Error reading /proc/net/arp: %s", e)

        sys_name = platform.system().lower()
        if sys_name == "linux":
            try:
                out = subprocess.check_output(
                    ["ip", "neigh", "show"],
                    stderr=subprocess.DEVNULL,
                    timeout=2.0
                ).decode("utf-8", errors="ignore")
                for m in IP_NEIGH_ALL_RE.finditer(out):
                    ip = normalize_ip(m.group(1))
                    raw_mac = m.group(2)
                    state = m.group(3).upper()
                    if state in ("REACHABLE", "STALE", "DELAY", "PERMANENT", "PROBE"):
                        mac = normalize_mac(raw_mac)
                        if ip and mac:
                            ip_to_mac[ip] = mac
            except Exception:
                pass
        elif sys_name == "darwin":
            try:
                out = subprocess.check_output(
                    ["arp", "-an"],
                    stderr=subprocess.DEVNULL,
                    timeout=2.0
                ).decode("utf-8", errors="ignore")
                for m in ARP_MACOS_RE.finditer(out):
                    ip = normalize_ip(m.group(1))
                    mac = normalize_mac(m.group(2))
                    if ip and mac:
                        ip_to_mac[ip] = mac
            except Exception:
                pass
            try:
                out6 = subprocess.check_output(
                    ["ndp", "-an"],
                    stderr=subprocess.DEVNULL,
                    timeout=2.0
                ).decode("utf-8", errors="ignore")
                for m in NDP_MACOS_RE.finditer(out6):
                    ip6 = normalize_ip(m.group(1))
                    mac = normalize_mac(m.group(2))
                    if ip6 and mac:
                        ip_to_mac[ip6] = mac
            except Exception:
                pass

        return ip_to_mac

    def resolve_ptr_hostname(self, ip):
        if not ip or ip in ("127.0.0.1", "::1", "0.0.0.0"):
            return "localhost" if ip in ("127.0.0.1", "::1") else ""

        if not self.gateway_ip:
            self.gateway_ip = detect_default_gateway()

        gw_raw = (self.gateway_ip or "").strip()
        if gw_raw and gw_raw not in ("127.0.0.1", "0.0.0.0"):
            gw_host = gw_raw
            gw_port = 53
            if gw_raw.count(":") == 1:
                h_part, p_part = gw_raw.rsplit(":", 1)
                try:
                    gw_port = int(p_part)
                    gw_host = h_part.strip()
                except ValueError:
                    pass
            try:
                rev_name = dns.reversename.from_address(ip)
                q = dns.message.make_query(rev_name, dns.rdatatype.PTR)
                resp = dns.query.udp(q, gw_host, port=gw_port, timeout=1.0)
                for rrset in resp.answer:
                    if rrset.rdtype == dns.rdatatype.PTR:
                        for rdata in rrset:
                            target = rdata.target.to_text().rstrip(".")
                            if target and not target.startswith("in-addr.arpa"):
                                return target.split(".")[0] if target.endswith((".local", ".lan", ".home")) else target
            except Exception:
                pass

        try:
            old_t = socket.getdefaulttimeout()
            socket.setdefaulttimeout(1.0)
            try:
                host, _, _ = socket.gethostbyaddr(ip)
                if host and host != ip:
                    return host.rstrip(".")
            finally:
                socket.setdefaulttimeout(old_t)
        except Exception:
            pass

        return ""

    def run_discovery_cycle(self):
        now = time.time()
        arp_map = self.read_system_arp_table()

        dirty_records = {}
        deleted_macs = set()
        merged_mac_pairs = []
        new_default_macs = []
        ips_needing_ptr = []

        with self._lock:
            all_candidate_ips = set(self.by_ip.keys()) | set(arp_map.keys()) | set(self._pending_ips)
            self._pending_ips.clear()

            for raw_ip in all_candidate_ips:
                ip = normalize_ip(raw_ip)
                if not ip:
                    continue
                real_mac = arp_map.get(ip)
                cur_mac = self.by_ip.get(ip)

                if real_mac:
                    syn_key = f"ip:{ip}"
                    syn_rec = self.by_mac.pop(syn_key, None) if cur_mac == syn_key or syn_key in self.by_mac else None
                    if syn_rec:
                        deleted_macs.add(syn_key)
                        merged_mac_pairs.append((syn_key, real_mac))
                        self.ips_by_mac.pop(syn_key, None)
                        syn_svcs = self.client_blocked_services.pop(syn_key, set())
                        if syn_svcs:
                            self.client_blocked_services.setdefault(real_mac, set()).update(syn_svcs)
                        syn_groups = self.member_groups.pop(syn_key, set())
                        if syn_groups:
                            existing_gset = self.member_groups.get(real_mac)
                            if not existing_gset:
                                self.member_groups[real_mac] = set(syn_groups)
                            else:
                                custom_merged = (existing_gset | syn_groups) - {self.all_group_id}
                                if custom_merged:
                                    if self.all_group_id in existing_gset and self.all_group_id in syn_groups:
                                        self.member_groups[real_mac] = custom_merged | {self.all_group_id}
                                    else:
                                        self.member_groups[real_mac] = custom_merged
                                else:
                                    self.member_groups[real_mac] = {self.all_group_id}

                    existing_real = self.by_mac.get(real_mac)
                    if existing_real:
                        if syn_rec:
                            existing_real["first_seen"] = min(existing_real["first_seen"], syn_rec["first_seen"])
                            existing_real["last_seen"] = max(existing_real["last_seen"], syn_rec["last_seen"])
                            if not existing_real.get("custom_name") and syn_rec.get("custom_name"):
                                existing_real["custom_name"] = syn_rec["custom_name"]
                            if not existing_real.get("auto_hostname") and syn_rec.get("auto_hostname"):
                                existing_real["auto_hostname"] = syn_rec["auto_hostname"]
                        if not self.member_groups.get(real_mac):
                            self.member_groups[real_mac] = {self.all_group_id}
                            new_default_macs.append(real_mac)
                        self._register_ip_for_mac_locked(real_mac, ip)
                        existing_real["display_name"] = self._compute_display_name(existing_real)
                        self._decorate_client_groups_locked(existing_real)
                        dirty_records[real_mac] = dict(existing_real)
                    else:
                        base_first = syn_rec["first_seen"] if syn_rec else now
                        base_last = syn_rec["last_seen"] if syn_rec else now
                        base_custom = (syn_rec.get("custom_name") or "") if syn_rec else ""
                        base_auto = (syn_rec.get("auto_hostname") or "") if syn_rec else ""
                        if syn_rec is not None or ip in self.by_ip:
                            if not self.member_groups.get(real_mac):
                                self.member_groups[real_mac] = {self.all_group_id}
                                new_default_macs.append(real_mac)
                            self._register_ip_for_mac_locked(real_mac, ip)
                            new_rec = {
                                "mac_address": real_mac,
                                "last_ip": ip,
                                "auto_hostname": base_auto,
                                "custom_name": base_custom,
                                "first_seen": base_first,
                                "last_seen": base_last,
                            }
                            new_rec["display_name"] = self._compute_display_name(new_rec)
                            self._decorate_client_groups_locked(new_rec)
                            self.by_mac[real_mac] = new_rec
                            dirty_records[real_mac] = dict(new_rec)
                else:
                    if cur_mac and cur_mac in self.by_mac:
                        if not self.member_groups.get(cur_mac):
                            self.member_groups[cur_mac] = {self.all_group_id}
                            new_default_macs.append(cur_mac)
                        rec = self.by_mac[cur_mac]
                        self._register_ip_for_mac_locked(cur_mac, ip)
                        self._decorate_client_groups_locked(rec)
                        dirty_records[cur_mac] = dict(rec)

            self._rebuild_compiled_client_policies_locked()
            for mac, rec in self.by_mac.items():
                self._decorate_client_groups_locked(rec)
                if not rec.get("auto_hostname"):
                    # Try IPv4 first, then any IPv6 address associated with this MAC
                    cand_ips = _sort_device_ips(self.ips_by_mac.get(mac, {rec.get("last_ip")}))
                    for cand_ip in cand_ips:
                        if not cand_ip:
                            continue
                        last_try = self._ptr_checked_ips.get(cand_ip, 0)
                        if (now - last_try) > 300.0:
                            self._ptr_checked_ips[cand_ip] = now
                            ips_needing_ptr.append((mac, cand_ip))
                            break

        for mac, ip in ips_needing_ptr[:6]:
            resolved_host = self.resolve_ptr_hostname(ip)
            if resolved_host:
                self.record_ptr_hostname(ip, resolved_host)

        if dirty_records or deleted_macs or merged_mac_pairs or new_default_macs:
            self._persist_records_batch(
                list(dirty_records.values()),
                deleted_macs=deleted_macs,
                merged_mac_pairs=merged_mac_pairs,
                new_default_macs=new_default_macs
            )

    async def discovery_loop(self, interval=12.0):
        logger.info("Bastion Client MAC/PTR discovery worker started (Gateway: %s).", self.gateway_ip or "auto")
        loop = asyncio.get_running_loop()
        while True:
            try:
                await loop.run_in_executor(None, self.run_discovery_cycle)
            except Exception as e:
                logger.error("Error in client discovery cycle: %s", e)

            slept = 0.0
            while slept < interval:
                await asyncio.sleep(1.0)
                slept += 1.0
                if self._pending_ips:
                    break

    def _resolve_target_mac_locked(self, identifier):
        ident = (identifier or "").strip()
        if not ident:
            return None

        if ident.startswith("ip:"):
            inner_ip = normalize_ip(ident[3:])
            if inner_ip in self.by_ip:
                mapped_mac = self.by_ip[inner_ip]
                if mapped_mac in self.by_mac:
                    return mapped_mac
            syn_key = f"ip:{inner_ip}"
            if syn_key in self.by_mac:
                return syn_key

        norm = normalize_mac(ident)
        if norm and norm in self.by_mac:
            return norm
        if ident in self.by_mac:
            return ident

        norm_ip = normalize_ip(ident)
        if norm_ip in self.by_ip:
            return self.by_ip[norm_ip]
        if f"ip:{norm_ip}" in self.by_mac:
            return f"ip:{norm_ip}"

        ident_low = ident.lower()
        for mac, rec in self.by_mac.items():
            disp = self._compute_display_name(rec)
            ckey = canonical_client_key(disp, rec.get("last_ip") or mac)
            if ident_low in (ckey, disp.lower(), (rec.get("custom_name") or "").strip().lower(), (rec.get("auto_hostname") or "").strip().lower()):
                return mac

        now = time.time()
        target_mac = norm if norm else f"ip:{norm_ip}"
        ip_val = "" if norm else norm_ip
        if not self.member_groups.get(target_mac):
            self.member_groups[target_mac] = {self.all_group_id}
        if ip_val:
            self._register_ip_for_mac_locked(target_mac, ip_val)
        rec = {
            "mac_address": target_mac,
            "last_ip": ip_val,
            "auto_hostname": "",
            "custom_name": "",
            "first_seen": now,
            "last_seen": now,
        }
        rec["display_name"] = self._compute_display_name(rec)
        self._decorate_client_groups_locked(rec)
        self.by_mac[target_mac] = rec
        return target_mac

    def set_custom_name(self, identifier, custom_name):
        clean_name = (custom_name or "").strip()
        with self._lock:
            target_mac = self._resolve_target_mac_locked(identifier)
            if not target_mac:
                return False, "Missing mac_address or client IP"
            rec = self.by_mac[target_mac]
            rec["custom_name"] = clean_name
            rec["display_name"] = self._compute_display_name(rec)
            self._rebuild_compiled_client_policies_locked()
            self._decorate_client_groups_locked(rec)
            snapshot = dict(rec)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(
                        """
                        INSERT INTO clients (mac_address, last_ip, auto_hostname, custom_name, first_seen, last_seen)
                        VALUES (?, ?, ?, ?, ?, ?)
                        ON CONFLICT(mac_address) DO UPDATE SET custom_name = excluded.custom_name
                        """,
                        (
                            snapshot["mac_address"],
                            snapshot.get("last_ip") or "",
                            snapshot.get("auto_hostname") or "",
                            clean_name,
                            float(snapshot.get("first_seen") or time.time()),
                            float(snapshot.get("last_seen") or time.time()),
                        )
                    )
        except Exception as e:
            logger.error("Failed to save custom_name for %s: %s", target_mac, e)

        logger.info("Updated client '%s' custom_name -> '%s'", target_mac, clean_name)
        return True, snapshot

    # ---- Group Management Methods ----
    def get_all_groups(self):
        with self._lock:
            out = []
            for gid, grp in self.groups_by_id.items():
                is_bi = bool(grp.get("is_builtin") or gid == self.all_group_id)
                members = sorted(
                    m for m, gset in self.member_groups.items()
                    if gid in gset and m in self.by_mac
                )
                blocked_svcs = sorted(self._effective_group_services_locked(gid))
                out.append({
                    "id": int(gid),
                    "name": grp["name"],
                    "description": grp.get("description") or "",
                    "is_builtin": int(is_bi),
                    "block_all_access": bool(int(grp.get("block_all_access") or 0)),
                    "blocked_service_ids": blocked_svcs,
                    "blocked_services_count": len(blocked_svcs),
                    "member_count": len(members),
                    "members": members,
                })
            out.sort(key=lambda g: (0 if g["is_builtin"] else 1, g["name"].lower()))
            return out

    def create_group(self, name, description="", client_macs=None, source_group_ids=None):
        clean_name = (name or "").strip()
        clean_desc = (description or "").strip()
        if not clean_name:
            return False, "Group name cannot be empty"
        if clean_name.lower() == "all":
            return False, "'All' is a reserved built-in group"

        with self._lock:
            for existing_g in self.groups_by_id.values():
                if existing_g["name"].lower() == clean_name.lower():
                    return False, f"Group '{clean_name}' already exists"

            parsed_source_gids = set()
            for raw_sgid in (source_group_ids or []):
                sgid = self.resolve_group_id_locked(raw_sgid)
                if sgid is not None:
                    parsed_source_gids.add(sgid)

            keep_all = (self.all_group_id in parsed_source_gids)

            assigned_macs = set()
            for raw_ident in (client_macs or []):
                tmac = self._resolve_target_mac_locked(raw_ident)
                if tmac:
                    assigned_macs.add(tmac)

            for sgid in parsed_source_gids:
                for m, gset in self.member_groups.items():
                    if sgid in gset and m in self.by_mac:
                        assigned_macs.add(m)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    cur = conn.execute(
                        "INSERT INTO client_groups (name, description, is_builtin, block_all_access) VALUES (?, ?, 0, 0)",
                        (clean_name, clean_desc)
                    )
                    new_id = int(cur.lastrowid)

                    if assigned_macs:
                        conn.executemany(
                            "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) VALUES (?, ?)",
                            [(mac, new_id) for mac in assigned_macs]
                        )
                        if not keep_all:
                            conn.executemany(
                                "DELETE FROM client_group_members WHERE mac_address = ? AND group_id = ?",
                                [(mac, self.all_group_id) for mac in assigned_macs]
                            )
        except sqlite3.IntegrityError:
            return False, f"Group '{clean_name}' already exists"
        except Exception as e:
            return False, str(e)

        with self._lock:
            self.groups_by_id[new_id] = {
                "id": new_id,
                "name": clean_name,
                "description": clean_desc,
                "is_builtin": 0,
                "block_all_access": 0,
            }
            self.group_blocked_services[new_id] = set()
            self._rebuild_compiled_policies_locked()
            for mac in assigned_macs:
                cur_set = self.member_groups.setdefault(mac, set())
                cur_set.add(new_id)
                if not keep_all:
                    cur_set.discard(self.all_group_id)
                rec = self.by_mac.get(mac)
                if rec:
                    self._decorate_client_groups_locked(rec)
                    if rec.get("last_ip"):
                        self._register_ip_for_mac_locked(mac, rec["last_ip"])

        logger.info("Created client group '%s' (id=%d) with %d members", clean_name, new_id, len(assigned_macs))
        return True, self.groups_by_id[new_id]

    def update_group(self, group_id, name=None, description=None):
        with self._lock:
            gid = self.resolve_group_id_locked(group_id)
            if gid is None:
                return False, "Group not found"
            grp = self.groups_by_id.get(gid)
            if grp.get("is_builtin") or gid == self.all_group_id:
                return False, "The built-in 'All' group cannot be renamed or modified"
            new_name = (name if name is not None else grp["name"]).strip()
            new_desc = (description if description is not None else grp.get("description", "")).strip()
            if not new_name or new_name.lower() == "all":
                return False, "Invalid group name"

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(
                        "UPDATE client_groups SET name = ?, description = ? WHERE id = ? AND is_builtin = 0",
                        (new_name, new_desc, gid)
                    )
        except sqlite3.IntegrityError:
            return False, f"Group '{new_name}' already exists"
        except Exception as e:
            return False, str(e)

        with self._lock:
            self.groups_by_id[gid]["name"] = new_name
            self.groups_by_id[gid]["description"] = new_desc
            self._rebuild_compiled_policies_locked()
            for rec in self.by_mac.values():
                self._decorate_client_groups_locked(rec)
        return True, self.groups_by_id[gid]

    def delete_group(self, group_id):
        with self._lock:
            gid = self.resolve_group_id_locked(group_id)
            if gid is None:
                return False, "Group not found"
            grp = self.groups_by_id.get(gid)
            if grp.get("is_builtin") or gid == self.all_group_id:
                return False, "The built-in 'All' group cannot be deleted"
            grp_name = grp["name"]

            orphaned_macs = []
            self.groups_by_id.pop(gid, None)
            self.group_blocked_services.pop(gid, None)
            self._rebuild_compiled_policies_locked()
            for mac, mset in self.member_groups.items():
                if gid in mset:
                    mset.discard(gid)
                    valid = {x for x in mset if x in self.groups_by_id}
                    if not valid:
                        mset.add(self.all_group_id)
                        orphaned_macs.append(mac)
            for rec in self.by_mac.values():
                self._decorate_client_groups_locked(rec)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("DELETE FROM group_blocked_services WHERE group_id = ?", (gid,))
                    conn.execute("DELETE FROM client_group_members WHERE group_id = ?", (gid,))
                    conn.execute("DELETE FROM client_groups WHERE id = ? AND is_builtin = 0", (gid,))
                    if orphaned_macs:
                        conn.executemany(
                            "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) VALUES (?, ?)",
                            [(m, self.all_group_id) for m in orphaned_macs]
                        )

                    wcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(whitelist_entries)").fetchall()}
                    if "group_ids" in wcols:
                        wrows = conn.execute("SELECT pattern, group_ids, group_id FROM whitelist_entries").fetchall()
                        for wr in wrows:
                            cur_gids = normalize_group_ids(group_ids=wr["group_ids"], group_id=wr["group_id"])
                            if gid in cur_gids:
                                next_gids = [x for x in cur_gids if x != gid and x in self.groups_by_id]
                                if not next_gids:
                                    next_gids = [self.all_group_id]
                                conn.execute(
                                    "UPDATE whitelist_entries SET group_id = ?, group_ids = ? WHERE pattern = ?",
                                    (next_gids[0], json.dumps(next_gids), wr["pattern"])
                                )
                    elif "group_id" in wcols:
                        conn.execute(
                            "UPDATE whitelist_entries SET group_id = ? WHERE group_id = ?",
                            (self.all_group_id, gid)
                        )
        except Exception as e:
            return False, str(e)

        logger.info("Deleted client group '%s' (id=%d), reassigned %d orphaned clients to 'All'", grp_name, gid, len(orphaned_macs))
        return True, grp_name

    def set_client_groups(self, identifier, group_ids):
        with self._lock:
            target_mac = self._resolve_target_mac_locked(identifier)
            if not target_mac:
                return False, "Client not found"

            current_gids = {
                int(gid) for gid in self.member_groups.get(target_mac, set())
                if int(gid) in self.groups_by_id
            }

            valid_gids = set()
            for raw_gid in (group_ids or []):
                resolved = self.resolve_group_id_locked(raw_gid)
                if resolved is not None:
                    valid_gids.add(resolved)

            if not valid_gids:
                valid_gids = {self.all_group_id}

            removed_gids = current_gids - valid_gids
            for gid in removed_gids:
                group = self.groups_by_id.get(gid) or {}
                if bool(group.get("is_builtin") or gid == self.all_group_id):
                    continue
                members = sum(
                    1 for mac, memberships in self.member_groups.items()
                    if mac in self.by_mac and gid in memberships
                )
                if members <= 1:
                    return False, f"Cannot remove the last client from group '{group.get('name', gid)}'. Add another client or delete the group."

            self.member_groups[target_mac] = set(valid_gids)
            rec = self.by_mac[target_mac]
            self._decorate_client_groups_locked(rec)
            if rec.get("last_ip"):
                norm_ip = normalize_ip(rec["last_ip"])
                self._register_ip_for_mac_locked(target_mac, norm_ip)
                syn_key = f"ip:{norm_ip}"
                if syn_key != target_mac and syn_key in self.member_groups:
                    self.member_groups[syn_key] = set(valid_gids)
            snapshot = dict(rec)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute("DELETE FROM client_group_members WHERE mac_address = ?", (target_mac,))
                    conn.executemany(
                        "INSERT OR IGNORE INTO client_group_members (mac_address, group_id) VALUES (?, ?)",
                        [(target_mac, gid) for gid in sorted(valid_gids)]
                    )
        except Exception as e:
            logger.error("Failed to save client group assignments for %s: %s", target_mac, e)
            return False, str(e)

        return True, snapshot

    def toggle_client_group(self, identifier, group_id):
        with self._lock:
            gid = self.resolve_group_id_locked(group_id)
            if gid is None:
                return False, "Group not found"
            target_mac = self._resolve_target_mac_locked(identifier)
            if not target_mac:
                return False, "Client not found"
            cur = {int(x) for x in self.member_groups.get(target_mac, set()) if int(x) in self.groups_by_id}
            if gid in cur:
                cur.discard(gid)
            else:
                cur.add(gid)

            if not cur:
                cur = {self.all_group_id}

        return self.set_client_groups(target_mac, list(cur))

    def get_all_clients(self, active_window_sec=900.0):
        now = time.time()
        with self._lock:
            out = []
            for mac, rec in self.by_mac.items():
                d = dict(rec)
                d["display_name"] = self._compute_display_name(d)
                d["canonical_key"] = canonical_client_key(d["display_name"], d.get("last_ip") or mac)
                self._decorate_client_groups_locked(d)
                d["is_active"] = bool((now - float(d.get("last_seen") or 0)) <= active_window_sec)
                out.append(d)
            out.sort(key=lambda x: float(x.get("last_seen") or 0), reverse=True)
            return out

    def purge_dormant_clients(self, cutoff_ts=None):
        """Permanently remove profiles dormant for more than seven days."""
        cutoff = float(cutoff_ts) if cutoff_ts is not None else time.time() - CLIENT_DORMANT_AFTER_SECONDS
        with self._lock:
            candidates = [
                (mac, dict(rec), set(self.ips_by_mac.get(mac) or []))
                for mac, rec in self.by_mac.items()
                if float(rec.get("last_seen") or 0) < cutoff
            ]
            if not candidates:
                return {"count": 0, "client_keys": [], "client_ips": []}

            macs = {mac for mac, _, _ in candidates}
            ips = set()
            keys = set()
            for mac, rec, rec_ips in candidates:
                last_ip = normalize_ip(rec.get("last_ip") or "")
                ips.update(ip for ip in rec_ips if ip)
                if last_ip:
                    ips.add(last_ip)
                keys.add(str(mac).strip().lower())
                canonical = canonical_client_key(self._compute_display_name(rec), last_ip or mac)
                if canonical:
                    keys.add(canonical.lower())
                for ip in rec_ips | ({last_ip} if last_ip else set()):
                    keys.update((ip.lower(), f"ip:{ip}".lower()))

            key_list = sorted(keys)
            ip_list = sorted(ips)
            mac_list = sorted(macs)
            key_marks = ",".join("?" for _ in key_list)
            mac_marks = ",".join("?" for _ in mac_list)

            # Keep the client record and its group membership removal in one transaction.
            with closing(self._get_conn()) as conn:
                with conn:
                    conn.execute(f"DELETE FROM clients WHERE mac_address IN ({mac_marks})", tuple(mac_list))
                    conn.execute(f"DELETE FROM client_group_members WHERE mac_address IN ({mac_marks})", tuple(mac_list))
                    conn.execute("CREATE TABLE IF NOT EXISTS client_blocked_services (client_key TEXT NOT NULL, service_id TEXT NOT NULL, PRIMARY KEY (client_key, service_id))")
                    conn.execute(f"DELETE FROM client_blocked_services WHERE LOWER(client_key) IN ({key_marks})", tuple(key_list))

            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("CREATE TABLE IF NOT EXISTS client_blocked_services (client_key TEXT NOT NULL, service_id TEXT NOT NULL, PRIMARY KEY (client_key, service_id))")
                    sconn.execute(f"DELETE FROM client_blocked_services WHERE LOWER(client_key) IN ({key_marks})", tuple(key_list))
                    tables = {str(row[0]).lower() for row in sconn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()}
                    if "timed_service_policies" in tables:
                        sconn.execute(f"DELETE FROM timed_service_policies WHERE scope_type='client' AND LOWER(scope_id) IN ({key_marks})", tuple(key_list))

            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute(f"DELETE FROM approved_devices WHERE device_key IN ({mac_marks})", tuple(mac_list))
            self.approved_devices = self.approved_devices - set(mac_list)

            # Remove cached resolver identities only after the persistent records are gone.
            for mac, _, rec_ips in candidates:
                self.by_mac.pop(mac, None)
                self.member_groups.pop(mac, None)
                self.ips_by_mac.pop(mac, None)
                for ip in rec_ips:
                    if self.by_ip.get(ip) == mac:
                        self.by_ip.pop(ip, None)
                    self.compiled_client_policies.pop(ip, None)
                self.compiled_client_policies.pop(mac, None)
            self._pending_ips.difference_update(ips)
            for key in keys:
                self.client_blocked_services.pop(key, None)
                self.timed_client_service_overrides.pop(key, None)
            self._rebuild_compiled_client_policies_locked()

        logger.info("Purged %d dormant client profile(s)", len(candidates))
        return {"count": len(candidates), "client_keys": key_list, "client_ips": ip_list}

    def get_ip_client_map(self, active_window_sec=900.0):
        now = time.time()
        with self._lock:
            mapping = {}
            for raw_ip, mac in self.by_ip.items():
                ip = normalize_ip(raw_ip)
                rec = self.by_mac.get(mac)
                if not rec:
                    continue
                self._decorate_client_groups_locked(rec)
                disp = self._compute_display_name(rec)
                ckey = canonical_client_key(disp, rec.get("last_ip") or ip)
                mapping[ip] = {
                    "mac_address": mac,
                    "last_ip": rec.get("last_ip") or ip,
                    "ips": rec.get("ips") or _sort_device_ips([ip]),
                    "auto_hostname": rec.get("auto_hostname") or "",
                    "custom_name": rec.get("custom_name") or "",
                    "display_name": disp,
                    "canonical_key": ckey,
                    "group_ids": rec.get("group_ids", [self.all_group_id]),
                    "custom_group_ids": rec.get("custom_group_ids", []),
                    "groups": rec.get("groups", [{"id": self.all_group_id, "name": "All", "is_builtin": 1}]),
                    "blocked_service_ids": rec.get("blocked_service_ids", []),
                    "group_blocked_services_map": rec.get("group_blocked_services_map", {}),
                    "effective_blocked_service_ids": rec.get("effective_blocked_service_ids", []),
                    "last_seen": float(rec.get("last_seen") or 0),
                    "is_active": bool((now - float(rec.get("last_seen") or 0)) <= active_window_sec),
                }
            return mapping
