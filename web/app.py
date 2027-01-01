import http.server, sqlite3, json, os, socket, urllib.parse, logging, threading, time, mimetypes, ipaddress
from contextlib import closing
from core.blocklists import BlocklistManager
from core.enterprise import EnterpriseManager
from core.subnet_policy import SubnetPolicyEngine
from core.device_fingerprint import DeviceFingerprintManager
from core.guards import Guards, normalize_group_ids
from core.auth import AuthManager, normalize_assigned_devices
from core.clients import ClientManager, normalize_ip, canonical_client_key, _sort_device_ips
from core.services import SERVICES_BY_ID, get_service_catalog_public
from core.resolver import DEFAULT_DNS_SETTINGS, UPSTREAM_PRESETS
from core.action_utils import ensure_query_action_schema, ensure_query_history_indexes
from core.history_retention import ConfirmationRequired
from core.domain_enrichment import DomainEnrichmentManager
from core.update_checker import get_update_status

logger = logging.getLogger("BastionDashboard")

BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WEB_DIR = os.path.dirname(os.path.abspath(__file__))
SERVER_START_TIME = time.time()
_SCHEMA_INIT_LOCK = threading.RLock()
_INITIALIZED_CACHE_DBS = set()
_AUTH_USER_UNRESOLVED = object()
_STATS_CACHE_LOCK = threading.RLock()
_STATS_RESPONSE_CACHE = {}
_STATS_RESPONSE_CACHE_TTL_SEC = 0.8
_STATS_RESPONSE_CACHE_MAX = 64


def _detect_local_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except Exception:
        return "0.0.0.0"


class BastionDashboardHandler(http.server.BaseHTTPRequestHandler):
    db_path = os.path.join(BASE_DIR, "data", "cache.db")
    never_block_path = os.path.join(BASE_DIR, "data", "never_block.txt")
    bastion_app = None
    warden_app = None
    _fallback_guards = None
    _fallback_clients = None
    _fallback_blocklists = None
    _fallback_enterprise = None
    _fallback_subnet_engine = None
    _fallback_fingerprint = None
    _fallback_auth = None
    _fallback_domain_insights = None

    def log_message(self, format, *args):
        pass

    def _app(self):
        return self.bastion_app or self.warden_app

    def _resolve_db_path(self):
        app = self._app()
        if app and hasattr(app, "cache") and hasattr(app.cache, "db_path"):
            return app.cache.db_path
        return self.db_path

    def _resolve_shield_db_path(self):
        bm = self._get_blocklist_manager()
        if bm and hasattr(bm, "shield_db_path"):
            return bm.shield_db_path
        db_dir = os.path.dirname(os.path.abspath(self._resolve_db_path()))
        return os.path.join(db_dir, "shield.db")

    def _get_guards(self):
        app = self._app()
        if app and hasattr(app, "guards") and app.guards:
            return app.guards
        if BastionDashboardHandler._fallback_guards is None:
            BastionDashboardHandler._fallback_guards = Guards(never_block_path=self.never_block_path)
        return BastionDashboardHandler._fallback_guards

    def _get_domain_insights(self):
        app = self._app()
        if app and getattr(app, "domain_insights", None):
            return app.domain_insights
        manager = BastionDashboardHandler._fallback_domain_insights
        if manager is None or manager.db_path != os.path.abspath(self._resolve_db_path()):
            BastionDashboardHandler._fallback_domain_insights = DomainEnrichmentManager(self._resolve_db_path(), self._get_guards())
        return BastionDashboardHandler._fallback_domain_insights

    def _get_client_manager(self):
        app = self._app()
        if app and hasattr(app, "client_manager") and app.client_manager:
            return app.client_manager
        if BastionDashboardHandler._fallback_clients is None:
            BastionDashboardHandler._fallback_clients = ClientManager(db_path=self._resolve_db_path())
        return BastionDashboardHandler._fallback_clients

    def _get_blocklist_manager(self):
        app = self._app()
        if app and hasattr(app, "resolver") and hasattr(app.resolver, "blocklist_manager") and app.resolver.blocklist_manager:
            return app.resolver.blocklist_manager
        if BastionDashboardHandler._fallback_blocklists is None:
            BastionDashboardHandler._fallback_blocklists = BlocklistManager(self._resolve_db_path())
        return BastionDashboardHandler._fallback_blocklists

    def _get_enterprise_manager(self):
        app = self._app()
        if app and hasattr(app, "resolver") and hasattr(app.resolver, "enterprise_manager") and app.resolver.enterprise_manager:
            return app.resolver.enterprise_manager
        if app and hasattr(app, "enterprise_manager") and app.enterprise_manager:
            return app.enterprise_manager
        if BastionDashboardHandler._fallback_enterprise is None:
            BastionDashboardHandler._fallback_enterprise = EnterpriseManager(
                shield_db_path=self._resolve_shield_db_path()
            )
        return BastionDashboardHandler._fallback_enterprise

    def _get_subnet_policy_engine(self):
        app = self._app()
        if app and hasattr(app, "resolver") and hasattr(app.resolver, "subnet_policy_engine") and app.resolver.subnet_policy_engine:
            return app.resolver.subnet_policy_engine
        if app and hasattr(app, "subnet_policy_engine") and app.subnet_policy_engine:
            return app.subnet_policy_engine
        if BastionDashboardHandler._fallback_subnet_engine is None:
            BastionDashboardHandler._fallback_subnet_engine = SubnetPolicyEngine(
                enterprise_manager=self._get_enterprise_manager()
            )
        return BastionDashboardHandler._fallback_subnet_engine

    def _get_fingerprint_manager(self):
        app = self._app()
        if app and hasattr(app, "resolver") and hasattr(app.resolver, "device_fingerprint") and app.resolver.device_fingerprint:
            return app.resolver.device_fingerprint
        if app and hasattr(app, "device_fingerprint") and app.device_fingerprint:
            return app.device_fingerprint
        if BastionDashboardHandler._fallback_fingerprint is None:
            BastionDashboardHandler._fallback_fingerprint = DeviceFingerprintManager(
                shield_db_path=self._resolve_shield_db_path(),
                cache_db_path=self._resolve_db_path(),
                client_manager=self._get_client_manager(),
            )
        return BastionDashboardHandler._fallback_fingerprint

    def _enrich_client_dict_with_subnet(self, client_obj):
        if not isinstance(client_obj, dict):
            return client_obj
        spe = self._get_subnet_policy_engine()
        if spe is not None:
            candidates = [client_obj.get("last_ip")] + list(client_obj.get("ips") or [])
            matched = None
            for cand in candidates:
                if cand:
                    matched = spe.match_ip(cand)
                    if matched:
                        break
            client_obj["subnet_label"] = matched.get("label") if matched else ""
            client_obj["subnet_cidr"] = matched.get("cidr") if matched else ""
            client_obj["subnet_mode"] = matched.get("policy_mode") if matched else ""

        fpm = self._get_fingerprint_manager()
        if fpm is not None:
            fpm.enrich_client_dict(client_obj)
        return client_obj

    def _get_conn(self):
        path = os.path.abspath(self._resolve_db_path())
        os.makedirs(os.path.dirname(path), exist_ok=True)
        c = sqlite3.connect(path, timeout=30.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute("PRAGMA synchronous=NORMAL;")
        c.execute("PRAGMA busy_timeout=30000;")
        return c

    def _get_shield_conn(self):
        path = os.path.abspath(self._resolve_shield_db_path())
        os.makedirs(os.path.dirname(path), exist_ok=True)
        c = sqlite3.connect(path, timeout=30.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute("PRAGMA synchronous=NORMAL;")
        c.execute("PRAGMA busy_timeout=30000;")
        return c

    def _get_uptime_seconds(self):
        app = self._app()
        start_ts = getattr(app, "start_time", SERVER_START_TIME) if app else SERVER_START_TIME
        return max(0, int(time.time() - start_ts))

    def _ensure_state_tables(self, conn):
        db_key = os.path.abspath(self._resolve_db_path())
        with _SCHEMA_INIT_LOCK:
            if db_key in _INITIALIZED_CACHE_DBS:
                table = conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='whitelist_entries'"
                ).fetchone()
                if table:
                    return
                _INITIALIZED_CACHE_DBS.discard(db_key)
            had_transaction = conn.in_transaction

            conn.execute("""
                CREATE TABLE IF NOT EXISTS system_state (
                    id INTEGER PRIMARY KEY CHECK (id = 1),
                    protection_enabled INTEGER NOT NULL DEFAULT 1,
                    disabled_until REAL DEFAULT NULL,
                    ai_enabled INTEGER NOT NULL DEFAULT 0
                )
            """)
            cols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(system_state)").fetchall()}
            if "ai_enabled" not in cols:
                conn.execute("ALTER TABLE system_state ADD COLUMN ai_enabled INTEGER NOT NULL DEFAULT 0")

            conn.execute("""
                INSERT OR IGNORE INTO system_state (id, protection_enabled, disabled_until, ai_enabled)
                VALUES (1, 1, NULL, 0)
            """)
            conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")

            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_groups (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    name TEXT UNIQUE NOT NULL,
                    description TEXT DEFAULT '',
                    is_builtin INTEGER DEFAULT 0,
                    block_all_access INTEGER DEFAULT 0
                )
            """)
            gcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(client_groups)").fetchall()}
            if "block_all_access" not in gcols:
                conn.execute("ALTER TABLE client_groups ADD COLUMN block_all_access INTEGER DEFAULT 0")

            conn.execute(
                "INSERT OR IGNORE INTO client_groups (id, name, description, is_builtin, block_all_access) "
                "VALUES (1, 'All', 'Default global group', 1, 0)"
            )

            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_group_members (
                    mac_address TEXT NOT NULL,
                    group_id INTEGER NOT NULL,
                    PRIMARY KEY (mac_address, group_id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS group_blocked_services (
                    group_id INTEGER NOT NULL,
                    service_id TEXT NOT NULL,
                    PRIMARY KEY (group_id, service_id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS client_blocked_services (
                    client_key TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    PRIMARY KEY (client_key, service_id)
                )
            """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS whitelist_entries (
                    pattern TEXT PRIMARY KEY,
                    type TEXT NOT NULL DEFAULT 'Exact',
                    rule_action TEXT NOT NULL DEFAULT 'allow',
                    source TEXT NOT NULL DEFAULT 'Manual Override',
                    added_at REAL NOT NULL DEFAULT 0,
                    group_id INTEGER NOT NULL DEFAULT 1,
                    group_ids TEXT NOT NULL DEFAULT '[1]'
                )
            """)
            w_info = conn.execute("PRAGMA table_info(whitelist_entries)").fetchall()
            wcols = {r["name"].lower() for r in w_info}
            pk_cols = [r["name"].lower() for r in w_info if r["pk"] > 0]

            if "rule_action" not in wcols:
                conn.execute("ALTER TABLE whitelist_entries ADD COLUMN rule_action TEXT NOT NULL DEFAULT 'allow'")
            if "group_id" not in wcols:
                conn.execute("ALTER TABLE whitelist_entries ADD COLUMN group_id INTEGER NOT NULL DEFAULT 1")

            if len(pk_cols) > 1 or "group_ids" not in wcols:
                has_gids_col = "group_ids" in wcols
                old_rows = conn.execute(
                    f"SELECT pattern, type, COALESCE(rule_action, 'allow') AS rule_action, "
                    f"COALESCE(source, 'Manual Override') AS source, COALESCE(added_at, 0) AS added_at, "
                    f"COALESCE(group_id, 1) AS group_id{', group_ids' if has_gids_col else ''} FROM whitelist_entries"
                ).fetchall()

                consolidated = {}
                for r in old_rows:
                    pat = r["pattern"]
                    gids = normalize_group_ids(
                        group_ids=r["group_ids"] if has_gids_col else None,
                        group_id=r["group_id"]
                    )
                    if pat in consolidated:
                        merged = sorted(set(consolidated[pat]["group_ids"]) | set(gids))
                        consolidated[pat]["group_ids"] = merged
                        consolidated[pat]["group_id"] = merged[0]
                        consolidated[pat]["added_at"] = max(consolidated[pat]["added_at"], float(r["added_at"] or 0))
                    else:
                        consolidated[pat] = {
                            "pattern": pat,
                            "type": r["type"] or Guards.classify_pattern(pat),
                            "rule_action": r["rule_action"] or "allow",
                            "source": r["source"] or "Manual Override",
                            "added_at": float(r["added_at"] or 0),
                            "group_id": gids[0],
                            "group_ids": gids,
                        }

                conn.executescript("""
                    CREATE TABLE IF NOT EXISTS whitelist_entries_v3 (
                        pattern TEXT PRIMARY KEY,
                        type TEXT NOT NULL DEFAULT 'Exact',
                        rule_action TEXT NOT NULL DEFAULT 'allow',
                        source TEXT NOT NULL DEFAULT 'Manual Override',
                        added_at REAL NOT NULL DEFAULT 0,
                        group_id INTEGER NOT NULL DEFAULT 1,
                        group_ids TEXT NOT NULL DEFAULT '[1]'
                    );
                    DELETE FROM whitelist_entries_v3;
                """)
                if consolidated:
                    conn.executemany(
                        "INSERT INTO whitelist_entries_v3 (pattern, type, rule_action, source, added_at, group_id, group_ids) "
                        "VALUES (?, ?, ?, ?, ?, ?, ?)",
                        [
                            (
                                c["pattern"],
                                c["type"],
                                c["rule_action"],
                                c["source"],
                                c["added_at"],
                                c["group_id"],
                                json.dumps(c["group_ids"]),
                            )
                            for c in consolidated.values()
                        ]
                    )
                conn.executescript("""
                    DROP TABLE whitelist_entries;
                    ALTER TABLE whitelist_entries_v3 RENAME TO whitelist_entries;
                """)

            conn.execute("""
                CREATE TABLE IF NOT EXISTS clients (
                    mac_address TEXT PRIMARY KEY,
                    last_ip TEXT,
                    auto_hostname TEXT,
                    custom_name TEXT,
                    first_seen REAL NOT NULL,
                    last_seen REAL NOT NULL
                )
            """)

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
            vcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(verdicts)").fetchall()}
            if vcols and "enabled" not in vcols:
                conn.execute("ALTER TABLE verdicts ADD COLUMN enabled INTEGER NOT NULL DEFAULT 1")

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
            hcols = {r["name"].lower() for r in conn.execute("PRAGMA table_info(query_history)").fetchall()}
            if hcols and "blocklist" not in hcols:
                conn.execute("ALTER TABLE query_history ADD COLUMN blocklist TEXT DEFAULT '-'")
            ensure_query_action_schema(conn)
            ensure_query_history_indexes(conn)

            # Some callers only close their connection. Commit our own schema
            # transaction before caching it, while preserving caller transactions.
            if not had_transaction:
                conn.commit()
            _INITIALIZED_CACHE_DBS.add(db_key)

    def _read_experimental_ai_config(self):
        app = self._app()
        engine = getattr(app, "engine", None) if app else None
        if engine:
            return engine.runtime_status(include_secret=True)

        saved_key = ""
        saved_enabled = False
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("CREATE TABLE IF NOT EXISTS dns_settings (key TEXT PRIMARY KEY, value TEXT)")
                    rows = dict(sconn.execute("SELECT key, value FROM dns_settings").fetchall())
                saved_key = (rows.get("gemini_api_key") or "").strip()
                saved_enabled = str(rows.get("ai_enabled") or "0").strip().lower() in ("1", "true", "yes", "on")
        except Exception:
            pass

        return {
            "gemini_api_key": saved_key,
            "gemini_api_key_set": bool(saved_key),
            "ai_enabled": bool(saved_enabled and bool(saved_key)) if saved_enabled else False,
            "ai_lazy_loaded": False,
        }

    def _persist_experimental_ai_config(self, api_key=None, ai_enabled=None):
        app = self._app()
        cur = self._read_experimental_ai_config()
        next_key = cur["gemini_api_key"] if api_key is None else str(api_key or "").strip()
        next_enabled = cur["ai_enabled"] if ai_enabled is None else bool(ai_enabled)
        if not next_key:
            next_enabled = False

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    sconn.execute("CREATE TABLE IF NOT EXISTS dns_settings (key TEXT PRIMARY KEY, value TEXT)")
                    sconn.executemany(
                        "INSERT OR REPLACE INTO dns_settings (key, value) VALUES (?, ?)",
                        [
                            ("gemini_api_key", next_key),
                            ("ai_enabled", "1" if next_enabled else "0"),
                        ],
                    )
        except Exception as e:
            logger.error("Failed persisting experimental AI settings to shield.db: %s", e)
            raise RuntimeError("Could not save Experimental AI settings to shield.db") from e

        if app and hasattr(app, "engine") and app.engine:
            app.engine.configure_runtime(
                api_key=next_key,
                enabled=next_enabled,
                model=getattr(app, "model", None),
                aggression=getattr(app, "aggression", None),
            )

        self._set_protection_state(ai_enabled=next_enabled)
        return self._read_experimental_ai_config()

    def _resolve_rule_group_ids(self, raw_group_ids=None, raw_group_id=None):
        cm = self._get_client_manager()
        resolved = set()
        candidates = []
        if raw_group_ids is not None:
            if isinstance(raw_group_ids, (list, tuple, set)):
                candidates.extend(raw_group_ids)
            else:
                candidates.extend(normalize_group_ids(group_ids=raw_group_ids))
        if raw_group_id is not None:
            candidates.append(raw_group_id)

        with cm._lock:
            for item in candidates:
                gid = cm.resolve_group_id_locked(item)
                if gid is not None:
                    resolved.add(int(gid))

        return sorted(resolved) if resolved else [1]

    def _sync_custom_rules_db_and_guards(self):
        guards = self._get_guards()
        cm = self._get_client_manager()
        guards.load_never_block()
        now = time.time()

        all_groups = cm.get_all_groups()
        group_name_map = {int(g["id"]): g["name"] for g in all_groups}

        with closing(self._get_conn()) as conn:
            with conn:
                self._ensure_state_tables(conn)
                db_rows = {
                    r["pattern"]: dict(r)
                    for r in conn.execute(
                        "SELECT pattern, type, COALESCE(rule_action, 'allow') AS rule_action, "
                        "source, added_at, COALESCE(group_id, 1) AS group_id, COALESCE(group_ids, '[1]') AS group_ids "
                        "FROM whitelist_entries"
                    ).fetchall()
                }

                for entry in guards.get_entries():
                    pat = entry["pattern"]
                    if pat not in db_rows:
                        act = entry.get("rule_action", "allow")
                        gids = self._resolve_rule_group_ids(entry.get("group_ids"), entry.get("group_id"))
                        conn.execute(
                            "INSERT OR IGNORE INTO whitelist_entries (pattern, type, rule_action, source, added_at, group_id, group_ids) "
                            "VALUES (?, ?, ?, ?, ?, ?, ?)",
                            (pat, entry["type"], act, entry.get("source") or "never_block.txt", now, gids[0], json.dumps(gids))
                        )

                for pat, row in db_rows.items():
                    act = "block" if str(row.get("rule_action", "allow")).lower() == "block" else "allow"
                    gids = self._resolve_rule_group_ids(row.get("group_ids"), row.get("group_id"))
                    guards.set_custom_rule(
                        pat,
                        rule_action=act,
                        source=row.get("source") or "Saved Override",
                        group_ids=gids
                    )

                final_rows = conn.execute(
                    "SELECT pattern, type, COALESCE(rule_action, 'allow') AS rule_action, "
                    "source, added_at, COALESCE(group_id, 1) AS group_id, COALESCE(group_ids, '[1]') AS group_ids "
                    "FROM whitelist_entries ORDER BY added_at DESC, pattern ASC"
                ).fetchall()
                out = []
                for r in final_rows:
                    d = dict(r)
                    gids = self._resolve_rule_group_ids(d.get("group_ids"), d.get("group_id"))
                    gnames = [group_name_map.get(gid, "All") for gid in gids]
                    d["group_id"] = gids[0]
                    d["group_ids"] = gids
                    d["group_name"] = ", ".join(gnames)
                    d["group_names"] = gnames
                    d["action"] = d["rule_action"]
                    out.append(d)
                return out

    def _set_custom_rule_entry(self, raw_pattern, rule_action="allow", source="Manual Override", group_id=None, group_ids=None):
        guards = self._get_guards()
        gids = self._resolve_rule_group_ids(group_ids, group_id)
        act = "block" if str(rule_action).lower() == "block" else "allow"

        ok, res = guards.set_custom_rule(raw_pattern, rule_action=act, source=source, group_ids=gids)
        if not ok:
            return False, res

        clean_pat = res
        ptype = Guards.classify_pattern(clean_pat)
        now = time.time()

        with closing(self._get_conn()) as conn:
            with conn:
                self._ensure_state_tables(conn)
                conn.execute(
                    "INSERT OR REPLACE INTO whitelist_entries (pattern, type, rule_action, source, added_at, group_id, group_ids) "
                    "VALUES (?, ?, ?, ?, ?, ?, ?)",
                    (clean_pat, ptype, act, source, now, gids[0], json.dumps(gids))
                )
                if 1 in gids:
                    if act == "allow":
                        conn.execute(
                            "UPDATE verdicts SET enabled = 0 WHERE LOWER(domain) = ? OR LOWER(domain) = ?",
                            (clean_pat.lower(), f"*.{clean_pat.lower().lstrip('*.')}")
                        )
                    else:
                        conn.execute(
                            "UPDATE verdicts SET enabled = 1 WHERE LOWER(domain) = ? OR LOWER(domain) = ?",
                            (clean_pat.lower(), f"*.{clean_pat.lower().lstrip('*.')}")
                        )
        app = self._app()
        if app and hasattr(app, "resolver"):
            app.resolver.invalidate_verdict_cache()
        return True, clean_pat

    def _remove_custom_rule_entry(self, raw_pattern, group_id=None):
        guards = self._get_guards()
        guards.remove_custom_rule(raw_pattern)
        clean_pat = (raw_pattern or "").strip()
        with closing(self._get_conn()) as conn:
            with conn:
                self._ensure_state_tables(conn)
                conn.execute(
                    "DELETE FROM whitelist_entries WHERE pattern = ? OR LOWER(pattern) = ?",
                    (clean_pat, clean_pat.lower().rstrip("."))
                )
        app = self._app()
        if app and hasattr(app, "resolver"):
            app.resolver.invalidate_verdict_cache()

    def _get_auth_manager(self):
        app = self._app()
        if app and hasattr(app, "auth_manager") and app.auth_manager:
            return app.auth_manager
        if BastionDashboardHandler._fallback_auth is None:
            BastionDashboardHandler._fallback_auth = AuthManager(shield_db_path=self._resolve_shield_db_path())
        return BastionDashboardHandler._fallback_auth

    def _get_session_cookie_raw(self):
        raw_cookie = self.headers.get("Cookie") or ""
        for part in raw_cookie.split(";"):
            part = part.strip()
            if not part or "=" not in part:
                continue
            k, v = part.split("=", 1)
            if k.strip() == AuthManager.COOKIE_NAME:
                return v.strip()
        return ""

    def _current_user(self):
        cached = getattr(self, "_request_user_cache", _AUTH_USER_UNRESOLVED)
        if cached is not _AUTH_USER_UNRESOLVED:
            return cached
        am = self._get_auth_manager()
        tok = self._get_session_cookie_raw()
        if not tok:
            user = None
        else:
            user = am.verify_session_cookie_value(tok)
        self._request_user_cache = user
        return user

    def _begin_request(self):
        # BaseHTTPRequestHandler can reuse a handler object on keep-alive
        # connections; authentication data must never cross request boundaries.
        self._request_user_cache = _AUTH_USER_UNRESOLVED

    @staticmethod
    def _invalidate_stats_response_cache():
        with _STATS_CACHE_LOCK:
            _STATS_RESPONSE_CACHE.clear()

    def _send_json_bytes(self, body, st=200, headers=None):
        try:
            self.send_response(st)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            for name, value in (headers or {}).items():
                self.send_header(name, value)
            self.end_headers()
            self.wfile.write(body)
        except BrokenPipeError:
            pass

    @staticmethod
    def _is_scoped_readonly(user):
        # Any device assignment restricts a read-only account. Only IP entries grant
        # access, so an assignment with no usable IP (for example a MAC address
        # saved by an earlier build) shows no device data. Without any assignment,
        # the account can view network-wide data and remains read-only.
        return bool(
            user
            and str(user.get("role") or "").lower() != "admin"
            and any(str(raw or "").strip() for raw in user.get("assigned_devices") or [])
        )

    @staticmethod
    def _assigned_ip_set(user):
        assigned_ips = set()
        for raw in (user or {}).get("assigned_devices") or []:
            value = str(raw or "").strip().lower()
            if value.startswith("ip:"):
                value = value[3:]
            try:
                assigned_ips.add(normalize_ip(str(ipaddress.ip_address(value))))
            except ValueError:
                continue
        return assigned_ips

    @classmethod
    def _scope_client_record(cls, user, record):
        if not record:
            return None
        scoped = dict(record)
        if not cls._is_scoped_readonly(user):
            return scoped

        assigned_ips = cls._assigned_ip_set(user)
        all_ips = [normalize_ip(ip) for ip in (record.get("ips") or []) if normalize_ip(ip)]
        if record.get("last_ip"):
            last_ip = normalize_ip(record.get("last_ip"))
            if last_ip and last_ip not in all_ips:
                all_ips.append(last_ip)
        visible_ips = [ip for ip in all_ips if ip in assigned_ips]

        if not visible_ips:
            return None
        scoped["ips"] = sorted(set(visible_ips))
        if normalize_ip(scoped.get("last_ip")) not in scoped["ips"]:
            scoped["last_ip"] = scoped["ips"][0]
        return scoped

    @classmethod
    def _scope_ip_map(cls, user, ip_map):
        if not cls._is_scoped_readonly(user):
            return {ip: dict(info) for ip, info in (ip_map or {}).items()}
        scoped_map = {}
        for raw_ip, info in (ip_map or {}).items():
            ip = normalize_ip(raw_ip)
            scoped_record = cls._scope_client_record(user, info)
            if ip and scoped_record and ip in scoped_record.get("ips", []):
                scoped_map[ip] = scoped_record
        return scoped_map

    @staticmethod
    def _apply_scoped_live_rates(latest, action_history, client_history):
        """Replaces network-wide live rates with rates for the account's own addresses."""
        actions = action_history[-1] if action_history else {}
        blocked = int(actions.get("block_ai") or 0) + int(actions.get("block_static") or 0)
        latest["action_qps"] = actions
        latest["client_qps"] = client_history[-1].get("clients", {}) if client_history else {}
        latest["qps"] = blocked + int(actions.get("allow") or 0)
        latest["blocked_qps"] = blocked

    @staticmethod
    def _scoped_chart_histories(engine, allowed_ips, ip_map):
        now_sec = int(time.time())
        start_sec = now_sec - 59
        action_buckets = {s: {"ts": s, "allow": 0, "block_ai": 0, "block_static": 0} for s in range(start_sec, now_sec + 1)}
        client_buckets = {s: {"ts": s, "clients": {}} for s in range(start_sec, now_sec + 1)}
        telemetry = getattr(engine, "telemetry_engine", None)
        if telemetry is None:
            return list(action_buckets.values()), list(client_buckets.values())
        with telemetry.vitals_lock:
            events = list(telemetry.rolling_60s_events)
        for event in events:
            if len(event) < 2:
                continue
            ts = int(event[0])
            ip = normalize_ip(event[1])
            if ts not in action_buckets or ip not in allowed_ips:
                continue
            action = str(event[4] if len(event) > 4 else "allow").lower()
            if action == "block_ai":
                action_buckets[ts]["block_ai"] += 1
            elif "block" in action:
                action_buckets[ts]["block_static"] += 1
            else:
                action_buckets[ts]["allow"] += 1
            info = ip_map.get(ip) or {}
            display_name = info.get("display_name") or ip
            key = canonical_client_key(display_name, ip)
            if key:
                client_counts = client_buckets[ts]["clients"]
                client_counts[key] = client_counts.get(key, 0) + 1
        return list(action_buckets.values()), list(client_buckets.values())

    @staticmethod
    def _readonly_get_allowed(path):
        if path in ("/api/auth/session", "/api/me", "/api/stats", "/api/state", "/api/telemetry", "/api/telemetry/history", "/api/emergency/status", "/api/rankings", "/api/chart-history/24h", "/api/query-history", "/api/version"):
            return True
        return False

    def _set_session_cookie(self, user_dict):
        am = self._get_auth_manager()
        val = am.create_session_cookie_value(user_dict)
        max_age = int(am.session_ttl_sec)
        secure = self._session_cookie_secure()
        secure_flag = "; Secure" if secure else ""
        return f"{AuthManager.COOKIE_NAME}={val}; Path=/; Max-Age={max_age}; HttpOnly; SameSite=Lax{secure_flag}"

    def _clear_session_cookie(self):
        secure_flag = "; Secure" if self._session_cookie_secure() else ""
        return f"{AuthManager.COOKIE_NAME}=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax{secure_flag}"

    def _session_cookie_secure(self):
        configured = os.environ.get("BASTION_COOKIE_SECURE")
        if configured is not None:
            return configured.strip().lower() in ("1", "true", "yes", "on")
        trust_proxy = os.environ.get("BASTION_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
        forwarded_proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
        return trust_proxy and forwarded_proto == "https"

    def _login_client_ip(self):
        peer_ip = getattr(self, "client_address", ("",))[0]
        trust_proxy = os.environ.get("BASTION_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
        proxy_ip = (self.headers.get("X-Real-IP") or "").strip()
        if trust_proxy and proxy_ip:
            try:
                return str(ipaddress.ip_address(proxy_ip))
            except ValueError:
                pass
        return peer_ip

    def _is_same_origin_unsafe_request(self):
        fetch_site = (self.headers.get("Sec-Fetch-Site") or "").strip().lower()
        if fetch_site == "cross-site":
            return False
        request_authority = self._parse_http_authority(self.headers.get("Host") or "")
        if not request_authority or not self._is_allowed_dashboard_host(request_authority[0], request_authority[1]):
            return False
        origin = self.headers.get("Origin")
        referer = self.headers.get("Referer")
        candidate = origin if origin is not None else referer
        if not candidate or candidate.strip().lower() == "null":
            return False
        configured_secure = os.environ.get("BASTION_COOKIE_SECURE", "").strip().lower() in ("1", "true", "yes", "on")
        trust_proxy = os.environ.get("BASTION_TRUST_PROXY", "").strip().lower() in ("1", "true", "yes", "on")
        forwarded_proto = (self.headers.get("X-Forwarded-Proto") or "").split(",", 1)[0].strip().lower()
        expected_scheme = "https" if configured_secure or (trust_proxy and forwarded_proto == "https") else "http"
        try:
            parsed = urllib.parse.urlsplit(candidate)
            if parsed.scheme.lower() != expected_scheme or parsed.username or parsed.password:
                return False
            if origin is not None and (parsed.path or parsed.query or parsed.fragment):
                return False
            origin_authority = self._parse_http_authority(parsed.netloc)
            return origin_authority == request_authority
        except (TypeError, ValueError):
            return False

    @staticmethod
    def _parse_http_authority(raw_authority):
        raw_authority = str(raw_authority or "").strip()
        if not raw_authority or any(ord(ch) < 33 or ord(ch) == 127 for ch in raw_authority):
            return None
        try:
            parsed = urllib.parse.urlsplit("//" + raw_authority)
            if parsed.username or parsed.password or parsed.path or parsed.query or parsed.fragment:
                return None
            hostname = (parsed.hostname or "").rstrip(".").lower()
            port = parsed.port
        except (TypeError, ValueError):
            return None
        if not hostname:
            return None
        return hostname, port

    @classmethod
    def _is_allowed_dashboard_host(cls, hostname, port):
        configured = os.environ.get("BASTION_ALLOWED_HOSTS")
        if configured is not None:
            allowed = set()
            for entry in configured.split(","):
                authority = cls._parse_http_authority(entry)
                if authority:
                    allowed.add(authority)
            return any(name == hostname and (allowed_port is None or allowed_port == port)
                       for name, allowed_port in allowed)

        # Without an explicit proxy/public hostname, accept local hostnames and
        # private/local IP literals only. This prevents a DNS-rebinding Host from
        # satisfying the Origin check merely by echoing its own attacker domain.
        builtins = {"localhost", socket.gethostname().strip(".").lower()}
        if hostname in builtins:
            return True
        try:
            address = ipaddress.ip_address(hostname)
        except ValueError:
            return False
        return address.is_private or address.is_loopback or address.is_link_local

    def _same_origin_rejection_message(self):
        """Explains a rejected request. It never changes whether a request is accepted."""
        generic = "Same-origin request required"
        if (self.headers.get("Sec-Fetch-Site") or "").strip().lower() == "cross-site":
            return generic
        authority = self._parse_http_authority(self.headers.get("Host") or "")
        if not authority or self._is_allowed_dashboard_host(*authority):
            return generic
        host = authority[0][:128]
        if ":" in host:
            host = f"[{host}]"
        if os.environ.get("BASTION_ALLOWED_HOSTS") is None:
            return (
                f"Bastion does not accept sign-in or changes through the dashboard host '{host}'. "
                "Open the dashboard using this machine's private LAN IP address, or set BASTION_ALLOWED_HOSTS "
                f"to every host name and IP address you use (including '{host}') and restart Bastion. "
                "Setting it replaces the built-in defaults."
            )
        return (
            f"The dashboard host '{host}' is not allowed by BASTION_ALLOWED_HOSTS. "
            "Add it to that setting and restart Bastion. The setting replaces the built-in defaults, "
            "so only the hosts listed there are accepted."
        )

    def _require_auth(self, path, method):
        am = self._get_auth_manager()
        if method == "GET" and path == "/api/auth/session":
            return True, self._current_user()
        if method == "POST" and path in ("/api/auth/login", "/api/auth/bootstrap"):
            if not self._is_same_origin_unsafe_request():
                self._send_json({"status": "forbidden", "message": self._same_origin_rejection_message()}, 403)
                return False, None
            return True, self._current_user()
        if method == "GET" and path in ("/", "/index.html"):
            return True, self._current_user()
        if method == "GET" and path.startswith("/static/"):
            return True, self._current_user()

        user = self._current_user()
        if not user:
            self._send_json({
                "status": "unauthorized",
                "message": "Authentication required",
                "needs_bootstrap": not am.has_any_users(),
            }, 401)
            return False, None

        if method in ("POST", "PUT", "PATCH", "DELETE") and not self._is_same_origin_unsafe_request():
            self._send_json({"status": "forbidden", "message": self._same_origin_rejection_message()}, 403)
            return False, user

        if user.get("must_change_password") and path not in ("/api/auth/profile", "/api/auth/logout", "/api/auth/session"):
            self._send_json({
                "status": "password_change_required",
                "message": "Password change required before accessing Bastion",
                "user": user,
            }, 403)
            return False, user

        if str(user.get("role")).lower() != "admin" and method == "GET" and not self._readonly_get_allowed(path):
            self._send_json({
                "status": "forbidden",
                "message": "Read-only accounts can access the Dashboard and Appearance only.",
            }, 403)
            return False, user

        admin_only_read = path.startswith("/api/users") or path == "/api/history-settings"
        is_write = method in ("POST", "PUT", "PATCH", "DELETE") and path not in ("/api/auth/login", "/api/auth/logout", "/api/auth/profile", "/api/auth/appearance", "/api/auth/dashboard-preferences", "/api/auth/bootstrap")
        if (admin_only_read or is_write) and str(user.get("role")).lower() != "admin":
            self._send_json({
                "status": "forbidden",
                "message": "Administrator privileges required for this action",
            }, 403)
            return False, user

        return True, user

    def serve_auth_session_api(self):
        am = self._get_auth_manager()
        user = self._current_user()
        self._send_json({
            "authenticated": bool(user),
            "needs_bootstrap": not am.has_any_users(),
            "user": user,
        })

    def handle_auth_bootstrap_api(self, d):
        am = self._get_auth_manager()
        ok, res = am.bootstrap_admin(
            username=d.get("username") or "",
            password=d.get("password") or "",
            display_name=d.get("display_name") or "",
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json(
            {"status": "success", "user": res},
            headers={"Set-Cookie": self._set_session_cookie(res)},
        )

    def handle_auth_login_api(self, d):
        am = self._get_auth_manager()
        remote_addr = self._login_client_ip()
        user = am.authenticate(d.get("username") or "", d.get("password") or "", remote_addr=remote_addr)
        if not user:
            return self._send_json({"status": "error", "message": "Invalid username or password"}, 401)
        self._send_json(
            {"status": "success", "user": user},
            headers={"Set-Cookie": self._set_session_cookie(user)},
        )

    def handle_auth_logout_api(self):
        self._send_json(
            {"status": "success"},
            headers={"Set-Cookie": self._clear_session_cookie()},
        )

    def handle_auth_profile_api(self, d):
        user = self._current_user()
        if not user:
            return self._send_json({"status": "error", "message": "Authentication required"}, 401)
        am = self._get_auth_manager()
        ok, res = am.update_own_profile(
            user_id=user["id"],
            display_name=d.get("display_name") if "display_name" in d else None,
            current_password=d.get("current_password"),
            new_password=d.get("new_password"),
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json(
            {"status": "success", "user": res},
            headers={"Set-Cookie": self._set_session_cookie(res)},
        )

    def handle_auth_appearance_api(self, d):
        user = self._current_user()
        if not user:
            return self._send_json({"status": "error", "message": "Authentication required"}, 401)
        ok, res = self._get_auth_manager().update_user_appearance(user["id"], d.get("theme_id"))
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json({"status": "success", "user": res})

    def handle_auth_dashboard_preferences_api(self, d):
        user = self._current_user()
        if not user:
            return self._send_json({"status": "error", "message": "Authentication required"}, 401)
        ok, res = self._get_auth_manager().update_user_dashboard_preferences(
            user["id"], d.get("dashboard_kpi_order"), d.get("dashboard_kpi_position"), d.get("dashboard_section_order")
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json({"status": "success", "user": res})

    def serve_users_api(self):
        am = self._get_auth_manager()
        self._send_json({"users": am.list_users()})

    def handle_users_create_api(self, d):
        am = self._get_auth_manager()
        ok, res = am.create_user(
            username=d.get("username") or "",
            password=d.get("password") or "",
            role=d.get("role") or "user",
            display_name=d.get("display_name") or "",
            assigned_devices=d.get("assigned_devices"),
            must_change_password=bool(d.get("must_change_password", False)),
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json({"status": "success", "user": res}, 201)

    def handle_users_update_api(self, uid_str, d):
        am = self._get_auth_manager()
        try:
            uid = int(uid_str)
        except (ValueError, TypeError):
            return self._send_json({"status": "error", "message": "Invalid user id"}, 400)
        ok, res = am.update_user_admin(
            user_id=uid,
            role=d.get("role") if "role" in d else None,
            display_name=d.get("display_name") if "display_name" in d else None,
            assigned_devices=d.get("assigned_devices") if "assigned_devices" in d else None,
            new_password=d.get("new_password") if "new_password" in d else None,
            must_change_password=d.get("must_change_password") if "must_change_password" in d else None,
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json({"status": "success", "user": res})

    def handle_users_delete_api(self, uid_str):
        user = self._current_user()
        am = self._get_auth_manager()
        try:
            uid = int(uid_str)
        except (ValueError, TypeError):
            return self._send_json({"status": "error", "message": "Invalid user id"}, 400)
        ok, res = am.delete_user(uid, acting_user_id=user["id"] if user else None)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        self._send_json({"status": "success", "deleted": res})

    def _send_json(self, p, st=200, headers=None):
        try:
            body = json.dumps(p).encode("utf-8")
            # Record successful control-plane changes without retaining request
            # bodies, credentials, user-entered text, or API keys.
            response_ok = not isinstance(p, dict) or str(p.get("status", "success")).lower() in ("success", "ok")
            if st < 400 and response_ok and getattr(self, "command", "") in ("POST", "PUT", "PATCH", "DELETE"):
                path = urllib.parse.urlparse(getattr(self, "path", "")).path
                labels = {
                    "/api/settings": "Settings updated", "/api/dns-settings": "DNS settings updated",
                    "/api/experimental": "Experimental settings updated", "/api/protection": "Protection state changed",
                    "/api/status": "Protection state changed", "/api/emergency/enable": "Emergency DNS Lock enabled",
                    "/api/emergency/disable": "Emergency DNS Lock disabled", "/api/blocklists": "Blocklist configuration changed",
                    "/api/shield": "Blocklist configuration changed", "/api/whitelist": "Domain rule changed",
                    "/api/custom-rules": "Domain rule changed", "/api/enterprise/config": "Security policy updated",
                    "/api/enterprise/subnets": "Subnet policy updated", "/api/dns-cache/flush": "DNS cache flushed",
                    "/api/device-hold": "New-device hold changed", "/api/clients/services": "Client service policy changed", "/api/client-services": "Client service policy changed",
                    "/api/groups": "Group configuration changed", "/api/telemetry": "Security event dismissed",
                }
                summary = labels.get(path)
                if not summary and path.startswith("/api/blocklists/"):
                    summary = "Blocklist configuration changed"
                if not summary and (path.startswith("/api/whitelist/") or path.startswith("/api/rules/")):
                    summary = "Domain rule changed"
                if not summary and (path.startswith("/api/clients/") or path.startswith("/api/groups/")):
                    summary = "Client or group policy changed"
                app = self._app()
                operational_log = getattr(getattr(getattr(app, "resolver", None), "operational_log", None), "record_event", None)
                if summary and callable(operational_log):
                    operational_log("policy_change", summary, severity="NOTICE")
            self._send_json_bytes(body, st=st, headers=headers)
            return body
        except (BrokenPipeError, TypeError, ValueError):
            return None

    def _read_json_body(self):
        try:
            n = int(self.headers.get("Content-Length", 0))
            if n <= 0:
                return {}
            return json.loads(self.rfile.read(n).decode("utf-8"))
        except Exception:
            return {}

    def serve_static_file(self, req_path):
        rel_path = urllib.parse.unquote(req_path[len("/static/"):]).lstrip("/\\")
        if not rel_path or ".." in rel_path.split("/") or ".." in rel_path.split("\\"):
            self.send_error(403)
            return

        candidate_roots = [
            os.path.abspath(os.path.join(BASE_DIR, "static")),
            os.path.abspath(os.path.join(WEB_DIR, "static")),
        ]
        target_file = None
        for root in candidate_roots:
            cand = os.path.abspath(os.path.join(root, rel_path))
            if (cand.startswith(root + os.sep) or cand == root) and os.path.isfile(cand):
                target_file = cand
                break

        if not target_file:
            self.send_error(404)
            return

        ext = os.path.splitext(target_file)[1].lower()
        content_type_map = {
            ".css": "text/css; charset=utf-8",
            ".js": "application/javascript; charset=utf-8",
            ".svg": "image/svg+xml",
            ".json": "application/json; charset=utf-8",
            ".png": "image/png",
            ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg",
            ".ico": "image/x-icon",
        }
        ctype = content_type_map.get(ext) or mimetypes.guess_type(target_file)[0] or "application/octet-stream"

        try:
            with open(target_file, "rb") as f:
                data = f.read()
            self.send_response(200)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-cache")
            self.end_headers()
            self.wfile.write(data)
        except BrokenPipeError:
            pass
        except Exception as e:
            logger.error("Error serving static file %s: %s", req_path, e)
            self.send_error(500)

    def serve_version_api(self, qs):
        """Return the local version and a cached, optional release-check result."""
        force = (qs.get("check", ["0"])[0] == "1")
        result = get_update_status(force=force)
        self._send_json(result, headers={"Cache-Control": "no-store"})

    def do_GET(self):
        self._begin_request()
        try:
            parsed = urllib.parse.urlparse(self.path)
            p = parsed.path
            qs = urllib.parse.parse_qs(parsed.query)
            allowed, _user = self._require_auth(p, 'GET')
            if not allowed:
                return
            if p in ('/api/auth/session', '/api/me'):
                return self.serve_auth_session_api()
            if p == '/api/version':
                return self.serve_version_api(qs)
            if p == '/api/users':
                return self.serve_users_api()

            if p in ("/", "/index.html"):
                self.serve_dashboard()
            elif p.startswith("/static/"):
                self.serve_static_file(p)
            elif p in ("/api/stats", "/api/state"):
                self.serve_stats_api()
            elif p == "/api/query-history":
                self.serve_query_history_api(qs)
            elif p == "/api/history-settings":
                self.serve_history_settings_api()
            elif p == "/api/logging":
                self.serve_operational_log_api(qs)
            elif p == "/api/rankings":
                self.serve_rankings_api(qs.get("category", [""])[0], qs.get("domain", [""])[0])
            elif p == "/api/chart-history/24h":
                self.serve_24h_chart_api()
            elif p in ("/api/telemetry", "/api/telemetry/history", "/api/anomalies"):
                self.serve_telemetry_api()
            elif p == "/api/clients":
                self.serve_clients_api()
            elif p == "/api/groups":
                self.serve_groups_api()
            elif p == "/api/device-hold":
                self._send_json(self._get_client_manager().get_device_hold_state())
            elif p == "/api/policies/services":
                self.serve_policies_services_api()
            elif p in ("/api/bypass", "/api/bypasses", "/api/bypass/list", "/api/overrides"):
                self.serve_bypasses_api()
            elif p == "/api/client-traffic":
                target = (qs.get("client", [""])[0] or qs.get("ip", [""])[0] or qs.get("mac", [""])[0]).strip()
                self.serve_client_traffic_api(target)
            elif p.startswith("/api/clients/") and p.endswith("/traffic"):
                mid = urllib.parse.unquote(p[len("/api/clients/"):-len("/traffic")]).strip("/")
                self.serve_client_traffic_api(mid)
            elif p.startswith("/api/clients/") and p.endswith("/fingerprint"):
                cid = urllib.parse.unquote(p[len("/api/clients/"):-len("/fingerprint")]).strip("/")
                self.serve_client_fingerprint_api(cid)
            elif p in ("/api/blocklists", "/api/shield"):
                self.serve_blocklists_api()
            elif p in ("/api/whitelist", "/api/custom-rules"):
                self.serve_whitelist_api()
            elif p == "/api/verdicts":
                self.serve_verdicts_api()
            elif p == "/api/domain-review":
                self.serve_domain_review_api()
            elif p in ("/api/protection", "/api/status"):
                st = self._get_protection_state()
                st["uptime_seconds"] = self._get_uptime_seconds()
                self._send_json(st)
            elif p == "/api/emergency/status":
                self.serve_emergency_lock_status()
            elif p in ("/api/settings", "/api/dns-settings", "/api/experimental"):
                self.serve_settings_api()
            elif p == "/api/security":
                self.serve_security_api()
            elif p == "/api/enterprise/config":
                self.serve_enterprise_config_api()
            elif p == "/api/enterprise/subnets":
                self.serve_enterprise_subnets_api()
            else:
                self.send_error(404)
        except Exception as e:
            logger.error("Unhandled GET %s error: %s", self.path, e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def do_POST(self):
        self._begin_request()
        try:
            p = urllib.parse.urlparse(self.path).path
            allowed, _user = self._require_auth(p, 'POST')
            if not allowed:
                return
            self._invalidate_stats_response_cache()
            d = self._read_json_body()
            if p == '/api/auth/bootstrap':
                return self.handle_auth_bootstrap_api(d)
            if p == '/api/auth/login':
                return self.handle_auth_login_api(d)
            if p == '/api/auth/logout':
                return self.handle_auth_logout_api()
            if p == '/api/auth/appearance':
                return self.handle_auth_appearance_api(d)
            if p == '/api/auth/dashboard-preferences':
                return self.handle_auth_dashboard_preferences_api(d)
            if p in ('/api/auth/profile', '/api/me'):
                return self.handle_auth_profile_api(d)
            if p == '/api/users':
                return self.handle_users_create_api(d)
            if p in ("/api/bypass", "/api/bypasses", "/api/bypass/create", "/api/bypass/revoke", "/api/overrides", "/api/overrides/create"):
                if p.endswith("/revoke"):
                    d["action"] = "revoke"
                elif p.endswith("/create"):
                    d["action"] = "create"
                self.handle_bypass_action(d)
            elif p in ("/api/blocklists", "/api/shield", "/api/blocklists/custom"):
                if p == "/api/blocklists/custom" and not d.get("action"):
                    d["action"] = "add"
                self.handle_blocklist_action(d)
            elif p.startswith("/api/blocklists/") and p.endswith("/toggle"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):-len("/toggle")]).strip("/")
                d["id"] = fid
                d["action"] = "toggle"
                self.handle_blocklist_action(d)
            elif p in ("/api/whitelist", "/api/custom-rules", "/api/rules/groups"):
                self.handle_whitelist_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/device-type"):
                cid = urllib.parse.unquote(p[len("/api/clients/"):-len("/device-type")]).strip("/")
                d["client_id"] = cid
                self.handle_client_device_type_action(d)
            elif p in ("/api/clients", "/api/clients/rename"):
                self.handle_clients_action(d)
            elif p == "/api/device-hold":
                self.handle_device_hold_action(d)
            elif p in ("/api/clients/services", "/api/client-services"):
                self.handle_client_services_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/services"):
                ident_from_path = urllib.parse.unquote(p[len("/api/clients/"):-len("/services")]).strip("/")
                if ident_from_path and not d.get("client") and not d.get("mac_address") and not d.get("client_ip"):
                    d["client"] = ident_from_path
                self.handle_client_services_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/groups"):
                mac_from_path = urllib.parse.unquote(p[len("/api/clients/"):-len("/groups")]).strip("/")
                d["mac_address"] = mac_from_path
                if "action" not in d:
                    d["action"] = "set_groups"
                self.handle_clients_action(d)
            elif p.startswith("/api/groups/") and p.endswith("/services"):
                gid_from_path = urllib.parse.unquote(p[len("/api/groups/"):-len("/services")]).strip("/")
                d["group_id"] = gid_from_path
                self.handle_group_services_action(d)
            elif p.startswith("/api/groups/") and p.endswith("/killswitch"):
                gid_from_path = urllib.parse.unquote(p[len("/api/groups/"):-len("/killswitch")]).strip("/")
                d["group_id"] = gid_from_path
                self.handle_group_killswitch_action(d)
            elif p == "/api/groups":
                self.handle_groups_action(d)
            elif p == "/api/history-settings":
                self.handle_history_settings_action(d)
            elif p == "/api/verdicts":
                self.handle_verdict_action(d)
            elif p == "/api/domain-review":
                self.handle_domain_review_action(d)
            elif p in ("/api/protection", "/api/status"):
                self.handle_protection_action(d)
            elif p == "/api/emergency/enable":
                self.handle_emergency_lock_enable()
            elif p == "/api/emergency/disable":
                self.handle_emergency_lock_disable()
            elif p in ("/api/settings", "/api/dns-settings", "/api/experimental"):
                self.handle_settings_action(d)
            elif p in ("/api/security", "/api/security/verify"):
                if p.endswith("/verify") and not d.get("action"):
                    d["action"] = "verify_upstreams"
                self.handle_security_action(d)
            elif p in ("/api/enterprise/config", "/api/enterprise/test-siem"):
                if p.endswith("/test-siem") and not d.get("action"):
                    d["action"] = "test_siem"
                self.handle_enterprise_config_action(d)
            elif p == "/api/enterprise/subnets":
                self.handle_enterprise_subnets_action(d)
            elif p == "/api/dns-cache/flush":
                d["action"] = "flush_dns_cache"
                self.handle_settings_action(d)
            elif p in ("/api/telemetry", "/api/anomalies", "/api/anomalies/dismiss"):
                self.handle_telemetry_action(d)
            else:
                self.send_error(404)
        except Exception as e:
            logger.error("Unhandled POST %s error: %s", self.path, e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def do_PATCH(self):
        self._begin_request()
        try:
            p = urllib.parse.urlparse(self.path).path
            allowed, _user = self._require_auth(p, 'PATCH')
            if not allowed:
                return
            self._invalidate_stats_response_cache()
            d = self._read_json_body()
            if p.startswith("/api/blocklists/") and p.endswith("/toggle"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):-len("/toggle")]).strip("/")
                d["id"] = fid
                d["action"] = "toggle"
                self.handle_blocklist_action(d)
            elif p.startswith("/api/blocklists/"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):]).strip("/")
                d["id"] = fid
                if not d.get("action"):
                    d["action"] = "rename" if "name" in d else "toggle"
                self.handle_blocklist_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/device-type"):
                cid = urllib.parse.unquote(p[len("/api/clients/"):-len("/device-type")]).strip("/")
                d["client_id"] = cid
                self.handle_client_device_type_action(d)
            else:
                self.send_error(404)
        except Exception as e:
            logger.error("Unhandled PATCH %s error: %s", self.path, e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def do_PUT(self):
        self._begin_request()
        try:
            p = urllib.parse.urlparse(self.path).path
            allowed, _user = self._require_auth(p, 'PUT')
            if not allowed:
                return
            self._invalidate_stats_response_cache()
            if p.startswith('/api/users/'):
                uid_s = urllib.parse.unquote(p[len('/api/users/'):]).strip('/')
                return self.handle_users_update_api(uid_s, self._read_json_body())
            d = self._read_json_body()
            if p.startswith("/api/blocklists/") and p.endswith("/toggle"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):-len("/toggle")]).strip("/")
                d["id"] = fid
                d["action"] = "toggle"
                self.handle_blocklist_action(d)
            elif p.startswith("/api/blocklists/"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):]).strip("/")
                d["id"] = fid
                if not d.get("action"):
                    d["action"] = "rename" if "name" in d else "toggle"
                self.handle_blocklist_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/device-type"):
                cid = urllib.parse.unquote(p[len("/api/clients/"):-len("/device-type")]).strip("/")
                d["client_id"] = cid
                self.handle_client_device_type_action(d)
            elif p.startswith("/api/groups/") and p.endswith("/services"):
                gid_from_path = urllib.parse.unquote(p[len("/api/groups/"):-len("/services")]).strip("/")
                d["group_id"] = gid_from_path
                self.handle_group_services_action(d)
            elif p.startswith("/api/groups/") and p.endswith("/killswitch"):
                gid_from_path = urllib.parse.unquote(p[len("/api/groups/"):-len("/killswitch")]).strip("/")
                d["group_id"] = gid_from_path
                self.handle_group_killswitch_action(d)
            elif p.startswith("/api/groups/"):
                gid = urllib.parse.unquote(p[len("/api/groups/"):]).strip("/")
                d["id"] = gid
                d["action"] = "update"
                self.handle_groups_action(d)
            elif p in ("/api/whitelist", "/api/custom-rules", "/api/rules/groups") or (p.startswith("/api/rules/") and p.endswith("/groups")):
                if p.startswith("/api/rules/") and p.endswith("/groups"):
                    pat_from_path = urllib.parse.unquote(p[len("/api/rules/"):-len("/groups")]).strip("/")
                    if pat_from_path and not d.get("domain") and not d.get("pattern"):
                        d["pattern"] = pat_from_path
                if "action" not in d:
                    d["action"] = "set_groups"
                self.handle_whitelist_action(d)
            elif p.startswith("/api/clients/") and p.endswith("/services"):
                ident_from_path = urllib.parse.unquote(p[len("/api/clients/"):-len("/services")]).strip("/")
                if ident_from_path and not d.get("client") and not d.get("mac_address") and not d.get("client_ip"):
                    d["client"] = ident_from_path
                self.handle_client_services_action(d)
            elif p.startswith("/api/clients/"):
                mac_from_path = urllib.parse.unquote(p[len("/api/clients/"):]).strip("/")
                if mac_from_path and not d.get("mac_address"):
                    d["mac_address"] = mac_from_path
                self.handle_clients_action(d)
            elif p in ("/api/settings", "/api/dns-settings", "/api/experimental"):
                self.handle_settings_action(d)
            elif p == "/api/enterprise/config":
                self.handle_enterprise_config_action(d)
            elif p == "/api/enterprise/subnets" or p.startswith("/api/enterprise/subnets/"):
                if p.startswith("/api/enterprise/subnets/"):
                    sid = urllib.parse.unquote(p[len("/api/enterprise/subnets/"):]).strip("/")
                    if sid and not d.get("id"):
                        d["id"] = sid
                self.handle_enterprise_subnets_action(d)
            else:
                self.send_error(404)
        except Exception as e:
            logger.error("Unhandled PUT %s error: %s", self.path, e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def do_DELETE(self):
        self._begin_request()
        try:
            p = urllib.parse.urlparse(self.path).path
            allowed, _user = self._require_auth(p, 'DELETE')
            if not allowed:
                return
            self._invalidate_stats_response_cache()
            if p.startswith('/api/users/'):
                uid_s = urllib.parse.unquote(p[len('/api/users/'):]).strip('/')
                return self.handle_users_delete_api(uid_s)
            if p.startswith("/api/bypass/"):
                bid = urllib.parse.unquote(p[len("/api/bypass/"):]).strip("/")
                self.handle_bypass_action({"action": "revoke", "id": bid})
            elif p.startswith("/api/overrides/"):
                bid = urllib.parse.unquote(p[len("/api/overrides/"):]).strip("/")
                self.handle_bypass_action({"action": "revoke", "id": bid})
            elif p.startswith("/api/blocklists/"):
                fid = urllib.parse.unquote(p[len("/api/blocklists/"):]).strip("/")
                self.handle_blocklist_action({"action": "delete", "id": fid})
            elif p.startswith("/api/groups/"):
                gid = urllib.parse.unquote(p[len("/api/groups/"):]).strip("/")
                self.handle_groups_action({"action": "delete", "id": gid})
            elif p.startswith("/api/enterprise/subnets/"):
                sid = urllib.parse.unquote(p[len("/api/enterprise/subnets/"):]).strip("/")
                self.handle_enterprise_subnets_delete(sid)
            else:
                self.send_error(404)
        except Exception as e:
            logger.error("Unhandled DELETE %s error: %s", self.path, e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def serve_dashboard(self):
        p = os.path.join(os.path.dirname(__file__), "index.html")
        with open(p, "rb") as f:
            b = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def serve_client_fingerprint_api(self, client_id):
        fpm = self._get_fingerprint_manager()
        res = fpm.get_client_fingerprint(client_id)
        self._send_json(res)

    def handle_client_device_type_action(self, d):
        fpm = self._get_fingerprint_manager()
        cm = self._get_client_manager()
        cid = (d.get("client_id") or d.get("client") or d.get("client_ip") or d.get("mac_address") or "").strip()
        if not cid:
            return self._send_json({"status": "error", "message": "Missing client identifier"}, 400)

        sel_type = d.get("selected_device_type") if "selected_device_type" in d else d.get("device_type")
        cust_lbl = d.get("custom_device_label") if "custom_device_label" in d else d.get("custom_label")
        ok, res = fpm.save_user_device_type(cid, selected_device_type=sel_type, custom_device_label=cust_lbl)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
        self._send_json({
            "status": "success",
            "fingerprint": res,
            "clients": all_c,
            "client_map": enriched_map,
        })

    def serve_enterprise_config_api(self):
        em = self._get_enterprise_manager()
        cfg = em.get_config()
        cfg["subnets"] = em.get_subnets()
        self._send_json(cfg)

    def handle_enterprise_config_action(self, d):
        em = self._get_enterprise_manager()
        app = self._app()
        action = str(d.get("action") or "save").strip().lower()

        if action == "delete_detection":
            ok = em.delete_tunneling_detection(d.get("event_id"))
            if not ok:
                return self._send_json({"status": "error", "message": "Unable to delete detection entry"}, 400)
            cfg = em.get_config()
            cfg["status"] = "success"
            cfg["subnets"] = em.get_subnets()
            return self._send_json(cfg)

        if action == "clear_detections":
            if not em.clear_tunneling_detections():
                return self._send_json({"status": "error", "message": "Unable to clear detection log"}, 500)
            cfg = em.get_config()
            cfg["status"] = "success"
            cfg["subnets"] = em.get_subnets()
            return self._send_json(cfg)

        if action in ("test_siem", "send_test_event"):
            cfg_keys = {
                "siem_enabled", "siem_webhook_url", "siem_syslog_host",
                "siem_syslog_port", "siem_protocol", "siem_event_mask"
            }
            if any(k in d for k in cfg_keys):
                ok_cfg, res_cfg = em.update_config(d)
                if not ok_cfg:
                    return self._send_json({"status": "error", "message": res_cfg}, 400)

            exporter = getattr(app, "siem_exporter", None) or (
                getattr(app.resolver, "siem_exporter", None) if (app and hasattr(app, "resolver")) else None
            )
            if exporter and hasattr(exporter, "send_test_event_sync"):
                ok_test, msg_test = exporter.send_test_event_sync(em.get_config())
                st_code = 200 if ok_test else 400
                return self._send_json({
                    "status": "success" if ok_test else "error",
                    "message": msg_test,
                    "config": em.get_config(),
                }, st_code)

            cur_cfg = em.get_config()
            proto = cur_cfg.get("siem_protocol", "json_webhook")
            target = (
                cur_cfg.get("siem_webhook_url")
                if proto == "json_webhook"
                else f"{cur_cfg.get('siem_syslog_host')}:{cur_cfg.get('siem_syslog_port', 514)}"
            )
            if not target or target.startswith(":"):
                return self._send_json({
                    "status": "error",
                    "message": "Configure a Webhook URL or Syslog Host:Port before sending a test event."
                }, 400)

            return self._send_json({
                "status": "success",
                "message": f"SIEM configuration validated for target ({target}).",
                "config": cur_cfg,
            })

        ok, res = em.update_config(d)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        res["status"] = "success"
        res["subnets"] = em.get_subnets()
        self._send_json(res)

    def serve_enterprise_subnets_api(self):
        em = self._get_enterprise_manager()
        self._send_json({
            "subnets": em.get_subnets(),
        })

    def handle_enterprise_subnets_action(self, d):
        em = self._get_enterprise_manager()
        action = str(d.get("action") or "upsert").strip().lower()
        if action in ("delete", "remove") and d.get("id") is not None:
            return self.handle_enterprise_subnets_delete(d.get("id"))

        ok, res = em.upsert_subnet(d)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        self._send_json({
            "status": "success",
            "subnets": res,
        })

    def handle_enterprise_subnets_delete(self, subnet_id):
        em = self._get_enterprise_manager()
        ok, res = em.delete_subnet(subnet_id)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        self._send_json({
            "status": "success",
            "subnets": res,
        })

    def serve_bypasses_api(self):
        app = self._app()
        cm = self._get_client_manager()
        bypasses = app.resolver.get_active_bypasses() if (app and hasattr(app, "resolver")) else []
        self._send_json({
            "server_time": time.time(),
            "active_bypasses": bypasses,
            "active_overrides": bypasses,
            "groups": cm.get_all_groups(),
        })

    def handle_bypass_action(self, d):
        app = self._app()
        cm = self._get_client_manager()
        if not app or not hasattr(app, "resolver"):
            return self._send_json({"status": "error", "message": "Resolver unavailable"}, 503)

        action = (d.get("action") or "create").strip().lower()
        if action in ("revoke", "delete", "remove"):
            bid = d.get("id")
            ok, res = app.resolver.revoke_temporary_bypass(bid)
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
            return self._send_json({
                "status": "success",
                "server_time": time.time(),
                "active_bypasses": res,
                "active_overrides": res,
                "groups": cm.get_all_groups(),
            })

        raw_dur = d.get("duration") if "duration" in d else d.get("seconds", "15m")
        ok, res = app.resolver.create_temporary_bypass(
            client_ip=d.get("client_ip") or d.get("ip"),
            group_id=d.get("group_id"),
            duration=raw_dur,
            reason=d.get("reason") or "",
            override_type=d.get("override_type") or d.get("type") or "bypass",
            duration_mode=d.get("duration_mode"),
            schedule_start_min=d.get("schedule_start_min"),
            schedule_end_min=d.get("schedule_end_min"),
            schedule_days=d.get("schedule_days"),
            timezone=d.get("timezone") or "",
        )
        if not ok:
            st_code = 409 if ("already" in str(res).lower() or "currently under" in str(res).lower()) else 400
            cur_list = app.resolver.get_active_bypasses()
            return self._send_json({
                "status": "conflict" if st_code == 409 else "error",
                "message": res,
                "active_bypasses": cur_list,
                "active_overrides": cur_list,
                "groups": cm.get_all_groups(),
            }, st_code)

        self._send_json({
            "status": "success",
            "server_time": time.time(),
            "active_bypasses": res,
            "active_overrides": res,
            "groups": cm.get_all_groups(),
        })

    def handle_device_hold_action(self, d):
        cm = self._get_client_manager()
        action = str(d.get("action") or "").strip().lower()
        if action == "set" and isinstance(d.get("enabled"), bool):
            cm.set_hold_new_devices(d["enabled"])
        elif action == "approve":
            ok, res = cm.approve_device(d.get("device"))
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
        else:
            return self._send_json({"status": "error", "message": "Invalid new-device hold request"}, 400)
        self._send_json({"status": "success", **cm.get_device_hold_state()})

    def serve_clients_api(self):
        app = self._app()
        cm = self._get_client_manager()
        cur_user = self._current_user()
        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        if self._is_scoped_readonly(cur_user):
            all_c = [scoped for c in all_c if (scoped := self._scope_client_record(cur_user, c))]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        scoped_map = self._scope_ip_map(cur_user, raw_map)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in scoped_map.items()}
        self._send_json({
            "clients": all_c,
            "groups": cm.get_all_groups() if not self._is_scoped_readonly(cur_user) else [],
            "services": get_service_catalog_public(),
            "timed_service_policies": app.resolver.get_timed_service_policies() if not self._is_scoped_readonly(cur_user) else [],
            "client_map": enriched_map
        })

    def serve_groups_api(self):
        app = self._app()
        cm = self._get_client_manager()
        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        self._send_json({
            "groups": cm.get_all_groups(),
            "clients": all_c,
            "timed_service_policies": app.resolver.get_timed_service_policies()
        })

    def serve_policies_services_api(self):
        app = self._app()
        cm = self._get_client_manager()
        self._send_json({
            "services": get_service_catalog_public(),
            "groups": cm.get_all_groups(),
            "timed_service_policies": app.resolver.get_timed_service_policies(),
        })

    def handle_group_services_action(self, d):
        app = self._app()
        cm = self._get_client_manager()
        raw_gid = d.get("group_id") if d.get("group_id") is not None else d.get("id")
        if raw_gid is None:
            return self._send_json({"status": "error", "message": "Missing group_id"}, 400)

        with cm._lock:
            resolved_gid = int(cm.resolve_group_id_locked(raw_gid) or 1)

        superseded_count = 0
        if d.get("service_id") and "duration_mode" in d:
            mode = d.get("duration_mode") or "permanent"
            ok, result = app.resolver.set_timed_service_policy(
                scope_type="group", scope_id=str(resolved_gid),
                service_id=d.get("service_id"), blocked=d.get("blocked", True), duration_mode=mode,
                duration=d.get("duration", "15m"), schedule_start_min=d.get("schedule_start_min"),
                schedule_end_min=d.get("schedule_end_min"), schedule_days=d.get("schedule_days"), timezone=d.get("timezone", ""),
            )
            if not ok:
                return self._send_json({"status": "error", "message": result}, 400)
            if mode != "permanent":
                if bool(d.get("blocked", True)):
                    superseded_count = int(app.resolver.policy_engine.wipe_all_client_service_rules_for_group(str(resolved_gid)) or 0)
                all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
                raw_map = cm.get_ip_client_map(active_window_sec=900.0)
                enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
                return self._send_json({
                    "status": "success",
                    "group_id": resolved_gid,
                    "superseded_client_rules_count": superseded_count,
                    "groups": cm.get_all_groups(),
                    "clients": all_c,
                    "client_map": enriched_map,
                    "services": get_service_catalog_public(),
                    "time_policy": result,
                    "timed_service_policies": app.resolver.get_timed_service_policies(),
                })

        ok, res = cm.update_group_services(
            group_id=raw_gid,
            service_id=d.get("service_id"),
            blocked=d.get("blocked"),
            blocked_service_ids=d.get("blocked_service_ids") if "blocked_service_ids" in d else None
        )
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        service_is_blocked = bool(d.get("service_id") and d.get("service_id") in res)
        if d.get("service_id"):
            app.resolver.policy_engine.sync_permanent_service_policy(
                "group", str(resolved_gid), d.get("service_id"), service_is_blocked)
        if service_is_blocked:
            superseded_count += int(app.resolver.policy_engine.wipe_all_client_service_rules_for_group(str(resolved_gid)) or 0)
        if "blocked_service_ids" in d:
            app.resolver.sync_permanent_service_policies("group", str(resolved_gid), res)
            if res:
                superseded_count += int(app.resolver.policy_engine.wipe_all_client_service_rules_for_group(str(resolved_gid)) or 0)

        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
        self._send_json({
            "status": "success",
            "group_id": int(resolved_gid),
            "blocked_service_ids": res,
            "superseded_client_rules_count": superseded_count,
            "groups": cm.get_all_groups(),
            "clients": all_c,
            "client_map": enriched_map,
            "services": get_service_catalog_public(),
            "timed_service_policies": app.resolver.get_timed_service_policies(),
        })

    def handle_client_services_action(self, d):
        app = self._app()
        cm = self._get_client_manager()
        raw_ident = (
            d.get("client")
            or d.get("mac_address")
            or d.get("client_ip")
            or d.get("ip")
            or d.get("id")
            or ""
        ).strip()
        if not raw_ident:
            return self._send_json({"status": "error", "message": "Missing client identifier"}, 400)

        if d.get("service_id") and "duration_mode" in d:
            with cm._lock:
                target_mac = cm._resolve_target_mac_locked(raw_ident)
            if not target_mac:
                return self._send_json({"status": "error", "message": "Client not found"}, 404)
            mode = d.get("duration_mode") or "permanent"
            if not bool(d.get("blocked", True)):
                with cm._lock:
                    client_rec = cm.by_mac.get(target_mac)
                    if client_rec:
                        cm._decorate_client_groups_locked(client_rec)
                        inherited_map = dict(client_rec.get("group_blocked_services_map") or {})
                    else:
                        inherited_map = {}
                inherited_group = inherited_map.get(str(d.get("service_id") or "").strip().lower())
                if inherited_group:
                    service_info = SERVICES_BY_ID.get(str(d.get("service_id") or "").strip().lower(), {})
                    service_label = service_info.get("name") or d.get("service_id")
                    return self._send_json({
                        "status": "error",
                        "message": (
                            f"{service_label} is inherited from group '{inherited_group}'. "
                            "Remove the service block from the group policy to change it for all members."
                        ),
                    }, 409)
            ok, result = app.resolver.set_timed_service_policy(
                scope_type="client", scope_id=target_mac, service_id=d.get("service_id"),
                blocked=d.get("blocked", True), duration_mode=mode, duration=d.get("duration", "15m"),
                schedule_start_min=d.get("schedule_start_min"), schedule_end_min=d.get("schedule_end_min"),
                schedule_days=d.get("schedule_days"), timezone=d.get("timezone", ""),
            )
            if not ok:
                return self._send_json({"status": "error", "message": result}, 400)
            if mode != "permanent":
                client = next((c for c in cm.get_all_clients(active_window_sec=900.0) if str(c.get("mac_address", "")).lower() == target_mac.lower()), {})
                all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
                raw_map = cm.get_ip_client_map(active_window_sec=900.0)
                enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
                return self._send_json({"status": "success", "client": self._enrich_client_dict_with_subnet(client),
                    "groups": cm.get_all_groups(), "clients": all_c, "client_map": enriched_map,
                    "services": get_service_catalog_public(), "time_policy": result,
                    "timed_service_policies": app.resolver.get_timed_service_policies()})

        ok, res = cm.update_client_services(
            identifier=raw_ident,
            service_id=d.get("service_id"),
            blocked=d.get("blocked"),
            blocked_service_ids=d.get("blocked_service_ids") if "blocked_service_ids" in d else None
        )
        if not ok:
            st_code = 409 if "locked by group" in str(res).lower() else 400
            return self._send_json({"status": "error", "message": res}, st_code)

        if "blocked_service_ids" in d:
            app.resolver.sync_permanent_service_policies("client", str(res.get("mac_address") or ""), res.get("blocked_service_ids", []))

        enriched_client = self._enrich_client_dict_with_subnet(dict(res))
        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}

        self._send_json({
            "status": "success",
            "client": enriched_client,
            "blocked_service_ids": enriched_client.get("blocked_service_ids", []),
            "group_blocked_services_map": enriched_client.get("group_blocked_services_map", {}),
            "effective_blocked_service_ids": enriched_client.get("effective_blocked_service_ids", []),
            "clients": all_c,
            "groups": cm.get_all_groups(),
            "client_map": enriched_map,
            "services": get_service_catalog_public(),
            "timed_service_policies": app.resolver.get_timed_service_policies(),
        })

    def handle_group_killswitch_action(self, d):
        cm = self._get_client_manager()
        app = self._app()
        raw_gid = d.get("group_id") if d.get("group_id") is not None else d.get("id")
        if raw_gid is None:
            return self._send_json({"status": "error", "message": "Missing group_id"}, 400)

        enabled = bool(d.get("enabled", d.get("block_all_access", False)))
        ok, res = cm.set_group_killswitch(raw_gid, enabled)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        resolved_gid = cm.resolve_group_id_locked(raw_gid) or 1
        if app and hasattr(app, "resolver"):
            app.resolver.sync_group_killswitch_override(resolved_gid, enabled)
            active_bypasses = app.resolver.get_active_bypasses()
        else:
            active_bypasses = []

        self._send_json({
            "status": "success",
            "group_id": int(resolved_gid),
            "block_all_access": enabled,
            "groups": cm.get_all_groups(),
            "active_bypasses": active_bypasses,
            "active_overrides": active_bypasses,
            "services": get_service_catalog_public(),
        })

    def handle_groups_action(self, d):
        cm = self._get_client_manager()
        app = self._app()
        action = (d.get("action") or "create").strip().lower()
        feed_assignment_changes = []
        ai_blocklist_group_change = None

        if action == "create":
            ok, res = cm.create_group(
                name=d.get("name"),
                description=d.get("description", ""),
                client_macs=d.get("client_macs") or [],
                source_group_ids=d.get("source_group_ids") or []
            )
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
        elif action in ("update", "rename", "edit"):
            gid = d.get("id") or d.get("group_id")
            if not gid:
                return self._send_json({"status": "error", "message": "Missing group id"}, 400)
            ok, res = cm.update_group(gid, name=d.get("name"), description=d.get("description"))
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
        elif action == "delete":
            gid = d.get("id") or d.get("group_id")
            if not gid:
                return self._send_json({"status": "error", "message": "Missing group id"}, 400)
            with cm._lock:
                resolved_gid = cm.resolve_group_id_locked(gid)
            ok, res = cm.delete_group(gid)
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
            feed_assignment_changes = self._get_blocklist_manager().remove_group_from_staged_assignments(
                resolved_gid, [group["id"] for group in cm.get_all_groups()]
            )
            if app and getattr(app, "resolver", None):
                current_scope = app.resolver.get_ai_blocklist_group_ids()
                remaining_ids = {int(group["id"]) for group in cm.get_all_groups()}
                next_scope = []
                for raw_group_id in current_scope:
                    try:
                        group_id = int(raw_group_id)
                    except (TypeError, ValueError):
                        continue
                    if group_id in remaining_ids and group_id not in next_scope:
                        next_scope.append(group_id)
                fallback_to_all = not next_scope
                if fallback_to_all:
                    next_scope = [int(getattr(cm, "all_group_id", 1) or 1)]
                if set(next_scope) != set(current_scope):
                    saved, result = app.resolver.save_ai_blocklist_group_ids(next_scope)
                    if saved:
                        ai_blocklist_group_change = {
                            "group_ids": result,
                            "fallback_to_all": fallback_to_all,
                        }
                    else:
                        logger.error("Could not update AI Blocklist scope after deleting group %s: %s", resolved_gid, result)
                        ai_blocklist_group_change = {"error": result}
            self._sync_custom_rules_db_and_guards()
        else:
            return self._send_json({"status": "error", "message": "Unknown group action"}, 400)

        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
        self._send_json({
            "status": "success",
            "groups": cm.get_all_groups(),
            "clients": all_c,
            "client_map": enriched_map,
            "feed_assignment_changes": feed_assignment_changes,
            "ai_blocklist_group_change": ai_blocklist_group_change,
        })

    def serve_client_traffic_api(self, identifier):
        cm = self._get_client_manager()
        app = self._app()
        cur_user = self._current_user()
        scoped_user = self._is_scoped_readonly(cur_user)
        all_clients = cm.get_all_clients(active_window_sec=900.0)
        ident = (identifier or "").strip()
        ident_low = ident.lower()
        norm_ident_ip = normalize_ip(ident)

        matched_client = None
        for c in all_clients:
            c_ips = [normalize_ip(x) for x in (c.get("ips") or [])]
            if (
                c.get("last_ip") == ident
                or c.get("last_ip") == norm_ident_ip
                or norm_ident_ip in c_ips
                or c.get("mac_address") == ident
                or c.get("mac_address") == f"ip:{norm_ident_ip}"
                or (c.get("canonical_key") or "").lower() == ident_low
                or (c.get("display_name") or "").strip().lower() == ident_low
            ):
                matched_client = c
                break

        target_ip = matched_client.get("last_ip") if matched_client else norm_ident_ip
        if scoped_user:
            scoped_client = self._scope_client_record(cur_user, matched_client) if matched_client else None
            assigned_ips = self._assigned_ip_set(cur_user)
            if scoped_client:
                visible_ips = set(scoped_client.get("ips") or [])
                requested_ip = normalize_ip(ident)
                matched_client = scoped_client
                target_ip = requested_ip if requested_ip in visible_ips else normalize_ip(scoped_client.get("last_ip"))
            elif target_ip and normalize_ip(target_ip) in assigned_ips:
                visible_ips = {normalize_ip(target_ip)}
                matched_client = None
            else:
                return self._send_json({"status": "forbidden", "message": "This account is not assigned to that IP address."}, 403)
            target_ip = normalize_ip(target_ip)
        if not matched_client and target_ip:
            cm.touch_client(target_ip)
            for c in cm.get_all_clients(active_window_sec=900.0):
                if c.get("last_ip") == target_ip:
                    matched_client = self._scope_client_record(cur_user, c) if scoped_user else c
                    break

        query_ips = set()
        if matched_client:
            for x in (matched_client.get("ips") or []):
                nx = normalize_ip(x)
                if nx and (not scoped_user or nx in visible_ips):
                    query_ips.add(nx)
                    if "." in nx:
                        query_ips.add(f"::ffff:{nx}")
        if target_ip:
            query_ips.add(target_ip)
            if "." in target_ip:
                query_ips.add(f"::ffff:{target_ip}")

        spe = self._get_subnet_policy_engine()
        queries = []
        total_q = 0
        blocked_q = 0
        if query_ips:
            try:
                placeholders = ",".join("?" for _ in query_ips)
                ip_params = tuple(sorted(query_ips))
                with closing(self._get_conn()) as conn:
                    self._ensure_state_tables(conn)
                    total_q = conn.execute(
                        f"SELECT COUNT(*) FROM query_history WHERE LOWER(client_ip) IN ({placeholders})",
                        ip_params
                    ).fetchone()[0]
                    blocked_q = conn.execute(
                        f"SELECT COUNT(*) FROM query_history WHERE LOWER(client_ip) IN ({placeholders}) AND action LIKE '%block%'",
                        ip_params
                    ).fetchone()[0]
                    rows = conn.execute(
                        f"SELECT q.timestamp, q.client_ip, q.domain, q.qtype, q.action, q.action_detail, q.category, "
                        f"COALESCE(NULLIF(q.blocklist, ''), '-') AS blocklist, v.confidence, v.reason "
                        f"FROM query_history q LEFT JOIN verdicts v ON q.domain=v.domain "
                        f"WHERE LOWER(q.client_ip) IN ({placeholders}) ORDER BY q.id DESC LIMIT 200",
                        ip_params
                    ).fetchall()
                    for r in rows:
                        d = dict(r)
                        cip = normalize_ip(d.get("client_ip") or "")
                        d["client_ip"] = cip
                        sp = spe.match_ip(cip) if spe else None
                        d["subnet_label"] = sp.get("label") if sp else ""
                        d["subnet_cidr"] = sp.get("cidr") if sp else ""
                        d["subnet_mode"] = sp.get("policy_mode") if sp else ""
                        queries.append(d)
            except Exception as e:
                logger.error("Error reading client traffic for %s: %s", target_ip, e)

        client_payload = matched_client or {
            "mac_address": f"ip:{target_ip}" if target_ip else "",
            "last_ip": target_ip,
            "ips": [target_ip] if target_ip else [],
            "auto_hostname": "",
            "custom_name": "",
            "display_name": target_ip or "Unknown",
            "canonical_key": canonical_client_key(target_ip, target_ip),
            "group_ids": [1],
            "custom_group_ids": [],
            "groups": [{"id": 1, "name": "All", "is_builtin": 1}],
            "blocked_service_ids": [],
            "group_blocked_services_map": {},
            "effective_blocked_service_ids": [],
            "last_seen": time.time(),
            "is_active": True
        }
        client_payload = self._enrich_client_dict_with_subnet(dict(client_payload))
        fpm = self._get_fingerprint_manager()
        fp_data = fpm.get_client_fingerprint(target_ip or ident) if fpm else {}

        active_bypasses = app.resolver.get_active_bypasses() if (app and hasattr(app, "resolver")) else []
        if scoped_user:
            active_bypasses = []
        visible_groups = matched_client.get("groups", []) if scoped_user and matched_client else cm.get_all_groups()
        self._send_json({
            "server_time": time.time(),
            "client": client_payload,
            "fingerprint": fp_data,
            "groups": visible_groups,
            "services": get_service_catalog_public(),
            "timed_service_policies": app.resolver.get_timed_service_policies() if (app and hasattr(app, "resolver")) else [],
            "active_bypasses": active_bypasses,
            "active_overrides": active_bypasses,
            "total_queries": total_q,
            "total_blocked": blocked_q,
            "queries": queries
        })

    def serve_query_history_api(self, qs):
        """Return filtered query history from SQLite, newest first, with cursor paging."""
        user = self._current_user()
        scoped_user = self._is_scoped_readonly(user)
        assigned_ips = self._assigned_ip_set(user) if scoped_user else set()

        clauses = []
        params = []
        selected_client = (qs.get("client", [""])[0] or "").strip()
        if selected_client:
            client_ip = normalize_ip(selected_client)
            if not client_ip:
                return self._send_json({"status": "error", "message": "Invalid client filter"}, 400)
            if scoped_user and client_ip not in assigned_ips:
                return self._send_json({"status": "forbidden", "message": "This account is not assigned to that IP address."}, 403)
            client_values = {client_ip}
            if "." in client_ip:
                client_values.add(f"::ffff:{client_ip}")
            placeholders = ",".join("?" for _ in client_values)
            clauses.append(f"LOWER(q.client_ip) IN ({placeholders})")
            params.extend(sorted(client_values))
        elif scoped_user:
            scoped_values = set(assigned_ips)
            scoped_values.update(f"::ffff:{ip}" for ip in assigned_ips if "." in ip)
            placeholders = ",".join("?" for _ in scoped_values)
            clauses.append(f"LOWER(q.client_ip) IN ({placeholders})")
            params.extend(sorted(scoped_values))

        domain = (qs.get("domain", [""])[0] or "").strip().lower().rstrip(".")
        if domain:
            clauses.append("LOWER(TRIM(q.domain)) = ?")
            params.append(domain)

        domain_contains = (qs.get("domain_contains", [""])[0] or "").strip().lower()
        if domain_contains:
            escaped_domain = domain_contains.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
            clauses.append("LOWER(TRIM(q.domain)) LIKE ? ESCAPE '\\'")
            params.append(f"%{escaped_domain}%")

        category = (qs.get("category", [""])[0] or "").strip()
        if category:
            if category.lower() == "legitimate":
                clauses.append("LOWER(TRIM(q.category)) IN ('protected', 'legitimate')")
            else:
                clauses.append("LOWER(TRIM(q.category)) = ?")
                params.append(category.lower())

        action = (qs.get("action", [""])[0] or "").strip().lower()
        if action in ("allow", "allowed", "guard"):
            clauses.append(
                "(LOWER(q.action) = 'allowed' OR LOWER(q.action) IN ('allow', 'guard') "
                "OR LOWER(COALESCE(q.action_detail, '')) IN ('allow', 'allowed', 'guard'))"
            )
        elif action in ("blocked", "block", "block_static", "block_ai", "deny", "denied"):
            clauses.append(
                "(LOWER(q.action) = 'blocked' OR LOWER(q.action) LIKE '%block%' "
                "OR LOWER(COALESCE(q.action_detail, '')) LIKE '%block%' "
                "OR LOWER(q.action) IN ('deny', 'denied'))"
            )

        where_sql = " AND ".join(clauses) if clauses else "1=1"
        try:
            requested_limit = str(qs.get("limit", ["500"])[0]).strip().lower()
            # "all" and 0 mean the largest page, not an unbounded response. Callers
            # follow next_cursor to read the rest.
            limit = 2000 if requested_limit in ("all", "0") else max(1, min(2000, int(requested_limit)))
            cursor = max(0, int(qs.get("cursor", ["0"])[0]))
        except (TypeError, ValueError):
            return self._send_json({"status": "error", "message": "Invalid paging values"}, 400)

        try:
            with closing(self._get_conn()) as conn:
                self._ensure_state_tables(conn)
                total = int(conn.execute(
                    f"SELECT COUNT(*) FROM query_history q WHERE {where_sql}",
                    tuple(params),
                ).fetchone()[0])
                page_clauses = list(clauses)
                page_params = list(params)
                if cursor:
                    page_clauses.append("q.id < ?")
                    page_params.append(cursor)
                page_where = " AND ".join(page_clauses) if page_clauses else "1=1"
                fetched = conn.execute(
                    f"SELECT q.id, q.timestamp, q.client_ip, q.domain, q.qtype, q.action, q.action_detail, "
                    f"q.category, COALESCE(NULLIF(q.blocklist, ''), '-') AS blocklist, v.confidence, v.reason "
                    f"FROM query_history q LEFT JOIN verdicts v ON q.domain=v.domain "
                    f"WHERE {page_where} ORDER BY q.id DESC LIMIT ?",
                    tuple(page_params + [limit + 1]),
                ).fetchall()

            has_more = len(fetched) > limit
            page_rows = fetched[:limit]
            rows = [dict(row) for row in page_rows]
            spe = self._get_subnet_policy_engine()
            for row in rows:
                client_ip = normalize_ip(row.get("client_ip") or "")
                row["client_ip"] = client_ip
                subnet = spe.match_ip(client_ip) if spe and client_ip else None
                row["subnet_label"] = subnet.get("label") if subnet else ""
                row["subnet_cidr"] = subnet.get("cidr") if subnet else ""
                row["subnet_mode"] = subnet.get("policy_mode") if subnet else ""
            next_cursor = int(page_rows[-1]["id"]) if has_more and page_rows else 0
            self._send_json({
                "status": "success",
                "server_time": time.time(),
                "rows": rows,
                "total": total,
                "next_cursor": next_cursor,
                "has_more": has_more,
                "limit": limit,
            })
        except Exception as e:
            logger.error("Error reading filtered query history: %s", e)
            self._send_json({"status": "error", "message": "Unable to read query history"}, 500)

    def serve_operational_log_api(self, qs):
        """Admin-only snapshot or incremental stream of DNS and operational activity."""
        user = self._current_user()
        if not user or str(user.get("role") or "").lower() != "admin":
            return self._send_json({"status": "forbidden", "message": "Administrator privileges required"}, 403)
        app = self._app()
        log_obj = getattr(getattr(app, "resolver", None), "operational_log", None)
        if log_obj is None:
            return self._send_json({"status": "error", "message": "Operational logging is unavailable"}, 503)
        mode = (qs.get("mode", ["static"])[0] or "static").strip().lower()
        if mode not in ("static", "live"):
            mode = "static"
        try:
            after_id = max(0, int(qs.get("after_event_id", [0])[0] or 0))
            after_query_id = max(0, int(qs.get("after_query_id", [0])[0] or 0))
            limit = max(1, min(500, int(qs.get("limit", [300])[0] or 300)))
        except (TypeError, ValueError):
            after_id, after_query_id, limit = 0, 0, 300
        events = log_obj.get_events(mode=mode, after_id=after_id, limit=limit)
        queries = []
        next_query_id = after_query_id
        try:
            log_db_uri = "file:" + urllib.parse.quote(os.path.abspath(self._resolve_db_path()), safe="/") + "?mode=ro"
            with closing(sqlite3.connect(log_db_uri, uri=True, timeout=0.2)) as conn:
                conn.row_factory = sqlite3.Row
                if mode == "live" and after_query_id:
                    fetched = conn.execute(
                        "SELECT id,timestamp,client_ip,domain,qtype,action,action_detail,category,blocklist "
                        "FROM query_history WHERE id > ? ORDER BY id ASC LIMIT ?", (after_query_id, limit)
                    ).fetchall()
                else:
                    fetched = conn.execute(
                        "SELECT id,timestamp,client_ip,domain,qtype,action,action_detail,category,blocklist "
                        "FROM query_history ORDER BY id DESC LIMIT ?", (limit,)
                    ).fetchall()
            if not (mode == "live" and after_query_id):
                fetched.reverse()
            for row in fetched:
                item = dict(row)
                detail = str(item.get("action_detail") or item.get("action") or "allowed")
                blocked = "block" in detail.lower() or "block" in str(item.get("action") or "").lower()
                item.update({
                    "query_key": f"{float(item.get('timestamp') or 0):.6f}|{item.get('client_ip') or ''}|{item.get('domain') or ''}|{detail}",
                    "severity": "WARNING" if blocked else "INFO",
                    "event_type": "dns_query",
                    "summary": f"[DNS] {'Blocked' if blocked else 'Allowed'} {item.get('domain') or ''}",
                    "details": {"qtype": item.get("qtype") or "", "action": detail,
                                "category": item.get("category") or "", "rule": item.get("blocklist") or "-"},
                })
                queries.append(item)
                next_query_id = max(next_query_id, int(item["id"]))
        except Exception:
            logger.debug("Could not read query history for live logging", exc_info=True)
        recent_queries = []
        if mode == "live":
            telemetry = getattr(app.resolver, "telemetry_engine", None)
            snapshot = telemetry.get_live_telemetry_snapshot() if telemetry else {}
            for row in (snapshot.get("recent_queries") or [])[:200]:
                detail = str(row.get("action_detail") or row.get("action") or "allowed")
                blocked = "block" in detail.lower() or "block" in str(row.get("action") or "").lower()
                recent_queries.append({**row,
                    "id": None,
                    "query_key": f"{float(row.get('timestamp') or 0):.6f}|{row.get('client_ip') or ''}|{row.get('domain') or ''}|{detail}",
                    "severity": "WARNING" if blocked else "INFO",
                    "event_type": "dns_query",
                    "summary": f"[DNS] {'Blocked' if blocked else 'Allowed'} {row.get('domain') or ''}",
                    "details": {"qtype": row.get("qtype") or "", "action": detail,
                                "category": row.get("category") or "", "rule": row.get("blocklist") or "-"},
                })
        self._send_json({
            "status": "success", "mode": mode, "events": events, "queries": queries,
            "recent_queries": recent_queries, "next_query_id": next_query_id,
            "dropped_events": int(log_obj.dropped_count),
            "demo_simulation": bool(globals().get("DEMO_SIMULATION_MODE", False)),
        })

    def handle_clients_action(self, d):
        cm = self._get_client_manager()
        action = (d.get("action") or "rename").strip().lower()
        ident = (d.get("mac_address") or d.get("ip") or d.get("client_ip") or "").strip()

        if action in ("update_services", "toggle_service", "set_services"):
            return self.handle_client_services_action(d)

        if action in ("set_device_type", "device_type"):
            d["client_id"] = ident
            return self.handle_client_device_type_action(d)

        if action == "discover":
            cm.run_discovery_cycle()
            all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
            raw_map = cm.get_ip_client_map(active_window_sec=900.0)
            enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
            return self._send_json({
                "status": "success",
                "clients": all_c,
                "groups": cm.get_all_groups(),
                "client_map": enriched_map
            })

        if action == "purge_dormant":
            purged = cm.purge_dormant_clients()
            app = self._app()
            resolver = getattr(app, "resolver", None) if app else None
            policy_engine = getattr(resolver, "policy_engine", None) if resolver else None
            if policy_engine:
                purged["overrides_removed"] = policy_engine.purge_client_overrides(
                    purged.get("client_ips", []), purged.get("client_keys", [])
                )
            fingerprint = self._get_device_fingerprint_manager()
            if fingerprint:
                purged["device_profiles_removed"] = fingerprint.purge_client_profiles(
                    purged.get("client_keys", []), purged.get("client_ips", [])
                )
            all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
            raw_map = cm.get_ip_client_map(active_window_sec=900.0)
            enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
            return self._send_json({
                "status": "success",
                "purged_count": int(purged.get("count") or 0),
                "clients": all_c,
                "groups": cm.get_all_groups(),
                "client_map": enriched_map,
            })

        if action == "set_groups":
            ok, res = cm.set_client_groups(ident, d.get("group_ids") if "group_ids" in d else [])
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
            all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
            raw_map = cm.get_ip_client_map(active_window_sec=900.0)
            enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
            return self._send_json({
                "status": "success",
                "client": self._enrich_client_dict_with_subnet(dict(res)),
                "clients": all_c,
                "groups": cm.get_all_groups(),
                "client_map": enriched_map
            })

        if action == "toggle_group":
            ok, res = cm.toggle_client_group(ident, d.get("group_id"))
            if not ok:
                return self._send_json({"status": "error", "message": res}, 400)
            all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
            raw_map = cm.get_ip_client_map(active_window_sec=900.0)
            enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
            return self._send_json({
                "status": "success",
                "client": self._enrich_client_dict_with_subnet(dict(res)),
                "clients": all_c,
                "groups": cm.get_all_groups(),
                "client_map": enriched_map
            })

        custom_name = d.get("custom_name")
        if custom_name is None:
            custom_name = d.get("name") or ""

        ok, res = cm.set_custom_name(ident, custom_name)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)

        all_c = [self._enrich_client_dict_with_subnet(c) for c in cm.get_all_clients(active_window_sec=900.0)]
        raw_map = cm.get_ip_client_map(active_window_sec=900.0)
        enriched_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_map.items()}
        self._send_json({
            "status": "success",
            "client": self._enrich_client_dict_with_subnet(dict(res)),
            "clients": all_c,
            "groups": cm.get_all_groups(),
            "client_map": enriched_map
        })

    def serve_stats_api(self):
        bm = self._get_blocklist_manager()
        cm = self._get_client_manager()
        app = self._app()
        cur_user = self._current_user()
        scoped_user = self._is_scoped_readonly(cur_user)
        cache_key = (
            str((cur_user or {}).get("role") or "anonymous").lower(),
            tuple(sorted(
                str(device or "").strip().lower()
                for device in (cur_user or {}).get("assigned_devices") or []
                if str(device or "").strip()
            )),
        )
        cache_now = time.monotonic()
        cached_body = None
        with _STATS_CACHE_LOCK:
            cached_response = _STATS_RESPONSE_CACHE.get(cache_key)
            if cached_response and cached_response[0] > cache_now:
                cached_body = cached_response[1]
        if cached_body is not None:
            self._send_json_bytes(cached_body)
            return

        tr = bm.get_total_rules()
        now = time.time()

        if app and hasattr(app, "resolver"):
            snap = app.resolver.get_live_telemetry_snapshot()
            tq = snap["total_queries"]
            tb = snap["total_blocked"]
            ab = snap["ai_blocked"]
            tv = snap["total_verdicts"]
            ac = snap["action_counts"]
            raw_cc = snap["client_counts"]
            raw_client_action_counts = snap.get("client_action_counts", {})
            top_domain_action_counts = snap.get("top_domain_action_counts", {})
            raw_last_seen = snap["client_last_seen"]
            raw_all_clients = set(snap["all_clients"])
            recent_rows = snap["recent_queries"]
        else:
            tq = tb = ab = tv = 0
            ac = {}
            raw_cc = {}
            raw_client_action_counts = {}
            top_domain_action_counts = {}
            raw_last_seen = {}
            raw_all_clients = set()
            recent_rows = []

        raw_ip_map = cm.get_ip_client_map(active_window_sec=900.0)
        raw_ip_map = self._scope_ip_map(cur_user, raw_ip_map)
        ip_map = {ip: self._enrich_client_dict_with_subnet(dict(info)) for ip, info in raw_ip_map.items()}
        allowed_ips = set(ip_map)
        scoped_chart_data = None
        if scoped_user:
            allowed_ips.update(self._assigned_ip_set(cur_user))

            def scope_ip_dict(source):
                return {normalize_ip(ip): value for ip, value in (source or {}).items()
                        if normalize_ip(ip) in allowed_ips}

            raw_cc = scope_ip_dict(raw_cc)
            raw_client_action_counts = scope_ip_dict(raw_client_action_counts)
            raw_last_seen = scope_ip_dict(raw_last_seen)
            raw_all_clients = {normalize_ip(ip) for ip in raw_all_clients if normalize_ip(ip) in allowed_ips}
            recent_rows = [row for row in recent_rows if normalize_ip(row.get("client_ip")) in allowed_ips]

            # The telemetry charts are rebuilt from the rolling in-memory event ring for
            # only the assigned IPs, avoiding canonical-device aggregation across IPs.
            scoped_chart_data = self._scoped_chart_histories(app.resolver, allowed_ips, ip_map) if app and hasattr(app, "resolver") else ([], [])

            scoped_totals = {"total": 0, "blocked": 0, "allowed": 0, "block_ai": 0}
            scoped_actions_total = {}
            for counts in raw_client_action_counts.values():
                for key in ("total", "blocked", "allowed"):
                    scoped_totals[key] += int((counts or {}).get(key) or 0)
                for action, amount in ((counts or {}).get("actions") or {}).items():
                    scoped_actions_total[action] = scoped_actions_total.get(action, 0) + int(amount or 0)
            tq = scoped_totals["total"]
            tb = scoped_totals["blocked"]
            ab = scoped_actions_total.get("block_ai", 0)
            tv = ab
            ac = scoped_actions_total
            top_domain_action_counts = {"blocked": {"domain": "", "count": 0}, "allowed": {"domain": "", "count": 0}}

        policy_engine = app.resolver.policy_engine if (app and hasattr(app, "resolver")) else None

        def _active_service_ids_for_client(client_ip, cinfo):
            active_ids = set(cinfo.get("effective_blocked_service_ids") or [])
            if not policy_engine:
                return sorted(active_ids)
            group_ids = {int(gid) for gid in (cinfo.get("group_ids") or [cm.all_group_id])}
            emergency = policy_engine.check_emergency_quarantine(client_ip, group_ids)
            bypass = policy_engine.check_active_override(client_ip, group_ids, override_type="bypass")
            block_all = policy_engine.check_active_override(client_ip, group_ids, override_type="block_all")
            group_kill, _ = cm.check_killswitch_for_groups(group_ids)
            if emergency:
                active_ids = set(SERVICES_BY_ID)
            elif bypass:
                active_ids.clear()
            elif block_all or group_kill:
                active_ids = set(SERVICES_BY_ID)
            else:
                subnet_policy = app.resolver.subnet_policy_engine.match_ip(client_ip) if app.resolver.subnet_policy_engine else None
                if subnet_policy and subnet_policy.get("policy_mode") == "bypass":
                    active_ids.clear()
            return sorted(sid for sid in active_ids if sid in SERVICES_BY_ID)

        for ip, cinfo in ip_map.items():
            cinfo["active_blocked_services"] = _active_service_ids_for_client(normalize_ip(ip), cinfo)

        for ip, cinfo in ip_map.items():
            nip = normalize_ip(ip)
            if not nip:
                continue
            raw_all_clients.add(nip)
            seen_ts = float(cinfo.get("last_seen") or 0)
            if seen_ts > raw_last_seen.get(nip, 0.0):
                raw_last_seen[nip] = seen_ts

        canonical_counts = {}
        canonical_action_counts = {}
        canonical_last_seen = {}
        canonical_clients = {}

        def _ensure_canonical_bucket(nip, cinfo=None):
            if cinfo is None:
                cinfo = ip_map.get(nip)
            disp_name = (cinfo.get("display_name") if cinfo else "") or nip
            ckey = canonical_client_key(disp_name, nip)
            bucket = canonical_clients.get(ckey)
            if bucket is None:
                seed_ips = list(cinfo.get("ips") or []) if cinfo else []
                seed_ips.append(nip)
                bucket = {
                    "key": ckey,
                    "display_name": disp_name,
                    "ips": set(normalize_ip(x) for x in seed_ips if normalize_ip(x)),
                    "query_count": 0,
                    "last_seen": 0.0,
                    "is_active": False,
                    "mac_address": cinfo.get("mac_address", "") if cinfo else f"ip:{nip}",
                    "groups": cinfo.get("groups", [{"id": 1, "name": "All", "is_builtin": 1}]) if cinfo else [{"id": 1, "name": "All", "is_builtin": 1}],
                    "subnet_label": cinfo.get("subnet_label", "") if cinfo else "",
                    "subnet_cidr": cinfo.get("subnet_cidr", "") if cinfo else "",
                    "subnet_mode": cinfo.get("subnet_mode", "") if cinfo else "",
                    "selected_device_type": cinfo.get("selected_device_type") if cinfo else None,
                    "device_type_label": cinfo.get("device_type_label", "") if cinfo else "",
                    "device_type_short": cinfo.get("device_type_short", "") if cinfo else "",
                    "active_blocked_services": set(cinfo.get("active_blocked_services") or []) if cinfo else set(),
                }
                canonical_clients[ckey] = bucket
            else:
                bucket["ips"].add(nip)
                if cinfo:
                    for x in (cinfo.get("ips") or []):
                        nx = normalize_ip(x)
                        if nx:
                            bucket["ips"].add(nx)
                    if disp_name and disp_name != nip and bucket["display_name"] in bucket["ips"]:
                        bucket["display_name"] = disp_name
                    if not bucket.get("subnet_label") and cinfo.get("subnet_label"):
                        bucket["subnet_label"] = cinfo.get("subnet_label", "")
                        bucket["subnet_cidr"] = cinfo.get("subnet_cidr", "")
                        bucket["subnet_mode"] = cinfo.get("subnet_mode", "")
                    if not bucket.get("selected_device_type") and cinfo.get("selected_device_type"):
                        bucket["selected_device_type"] = cinfo.get("selected_device_type")
                        bucket["device_type_label"] = cinfo.get("device_type_label", "")
                        bucket["device_type_short"] = cinfo.get("device_type_short", "")
                    bucket["active_blocked_services"].update(cinfo.get("active_blocked_services") or [])
            return ckey, bucket

        for nip, cnt in raw_cc.items():
            ckey, bucket = _ensure_canonical_bucket(nip)
            canonical_counts[ckey] = canonical_counts.get(ckey, 0) + int(cnt)
            bucket["query_count"] += int(cnt)

        for nip, action_counts in raw_client_action_counts.items():
            ckey, _ = _ensure_canonical_bucket(nip)
            totals = canonical_action_counts.setdefault(ckey, {"total": 0, "blocked": 0, "allowed": 0})
            for field in ("total", "blocked", "allowed"):
                totals[field] += int((action_counts or {}).get(field) or 0)

        for nip, ts in raw_last_seen.items():
            ckey, bucket = _ensure_canonical_bucket(nip)
            if ts > canonical_last_seen.get(ckey, 0.0):
                canonical_last_seen[ckey] = ts
            if ts > bucket["last_seen"]:
                bucket["last_seen"] = ts

        for ip, cinfo in ip_map.items():
            nip = normalize_ip(ip)
            if not nip:
                continue
            ckey, bucket = _ensure_canonical_bucket(nip, cinfo=cinfo)
            ts = float(cinfo.get("last_seen") or 0)
            if ts > canonical_last_seen.get(ckey, 0.0):
                canonical_last_seen[ckey] = ts
            if ts > bucket["last_seen"]:
                bucket["last_seen"] = ts

        active_client_count = 0
        for ckey, bucket in canonical_clients.items():
            bucket["ips"] = _sort_device_ips(bucket["ips"])
            bucket["active_blocked_services"] = sorted(bucket["active_blocked_services"])
            bucket["is_active"] = bool((now - bucket["last_seen"]) <= 900.0)
            if bucket["is_active"]:
                active_client_count += 1

        prot = self._get_protection_state(fast_in_memory=True)
        exp_cfg = self._read_experimental_ai_config()
        prot["ai_enabled"] = bool(exp_cfg["ai_enabled"])
        shield_status = bm.get_update_status()
        cache_stats = app.resolver.get_cache_stats() if (app and hasattr(app, "resolver")) else {
            "size": 0, "max_entries": 10000, "hits": 0, "misses": 0, "optimistic_hits": 0, "hit_rate": 0.0
        }
        active_bypasses = app.resolver.get_active_bypasses() if (app and hasattr(app, "resolver")) else []
        if scoped_user:
            active_bypasses = []
        vitals_snap = app.resolver.get_telemetry_vitals_snapshot() if (app and hasattr(app, "resolver")) else {
            "latest": {}, "query_actions_history": [], "client_activity_history": [], "anomalies": []
        }
        if scoped_chart_data is not None:
            scoped_actions, scoped_clients = scoped_chart_data
            vitals_snap["query_actions_history"] = scoped_actions
            vitals_snap["client_activity_history"] = scoped_clients
            self._apply_scoped_live_rates(
                vitals_snap.setdefault("latest", {}), scoped_actions, scoped_clients
            )
            vitals_snap["anomalies"] = []
        sec_status = app.resolver.get_security_status() if (app and hasattr(app, "resolver")) else {}
        if scoped_user:
            sec_status = {}

        response_payload = {
            "server_time": now,
            "total_queries": tq,
            "total_blocked": tb,
            "ai_blocked": ab,
            "total_verdicts": tv,
            "total_rules": tr,
            "recent_queries": recent_rows,
            "action_counts": ac,
            "client_counts": raw_cc,
            "client_last_seen": raw_last_seen,
            "canonical_client_counts": canonical_counts,
            "canonical_client_action_counts": canonical_action_counts,
            "top_domain_action_counts": top_domain_action_counts,
            "canonical_last_seen": canonical_last_seen,
            "canonical_clients": canonical_clients,
            "active_client_count": active_client_count,
            "all_clients": sorted(raw_all_clients),
            "client_map": ip_map,
            "groups": cm.get_all_groups() if not scoped_user else [],
            "services": get_service_catalog_public(),
            "active_bypasses": active_bypasses,
            "active_overrides": active_bypasses,
            "uptime_seconds": self._get_uptime_seconds(),
            "dns_listeners": app.get_dns_listener_status() if app and callable(getattr(app, "get_dns_listener_status", None)) else {},
            "shield": shield_status,
            "gravity": shield_status,
            "cache_stats": cache_stats,
            "telemetry": vitals_snap.get("latest") or {},
            "query_actions_history": vitals_snap.get("query_actions_history") or [],
            "client_activity_history": vitals_snap.get("client_activity_history") or [],
            "anomalies": vitals_snap.get("anomalies") or [],
            "security": sec_status,
            "protection": prot,
            "protection_enabled": prot["protection_enabled"],
            "ai_enabled": prot["ai_enabled"],
            "gemini_api_key_set": exp_cfg["gemini_api_key_set"],
            "ai_lazy_loaded": exp_cfg["ai_lazy_loaded"],
            "disabled_until": prot["disabled_until"]
        }
        response_body = json.dumps(response_payload).encode("utf-8")
        with _STATS_CACHE_LOCK:
            _STATS_RESPONSE_CACHE[cache_key] = (
                time.monotonic() + _STATS_RESPONSE_CACHE_TTL_SEC,
                response_body,
            )
            if len(_STATS_RESPONSE_CACHE) > _STATS_RESPONSE_CACHE_MAX:
                expired_keys = [
                    key for key, value in _STATS_RESPONSE_CACHE.items()
                    if value[0] <= time.monotonic()
                ]
                for key in expired_keys:
                    _STATS_RESPONSE_CACHE.pop(key, None)
                while len(_STATS_RESPONSE_CACHE) > _STATS_RESPONSE_CACHE_MAX:
                    _STATS_RESPONSE_CACHE.pop(next(iter(_STATS_RESPONSE_CACHE)))
        self._send_json_bytes(response_body)

    def _history_retention(self):
        app = self._app()
        return getattr(getattr(app, "resolver", None), "history_retention", None)

    def serve_history_settings_api(self):
        retention = self._history_retention()
        if retention is None:
            return self._send_json({"status": "error", "message": "History settings are unavailable"}, 503)
        try:
            self._send_json({"status": "success", **retention.status()})
        except Exception as e:
            logger.error("Error reading query history settings: %s", e)
            self._send_json({"status": "error", "message": "History settings are unavailable"}, 500)

    def _history_cut_since(self, window_start):
        cut = getattr(self._history_retention(), "cap_cut_ts", 0)
        return cut if isinstance(cut, (int, float)) and cut >= window_start else None

    def handle_history_settings_action(self, d):
        """Preview or apply the query history limits (administrators only)."""
        retention = self._history_retention()
        if retention is None:
            return self._send_json({"status": "error", "message": "History settings are unavailable"}, 503)
        action = d.get("action")
        if action not in ("preview", "apply"):
            return self._send_json({"status": "error", "message": "Unsupported history settings action"}, 400)
        age, records = d.get("max_age_days"), d.get("max_records")
        try:
            if action == "preview":
                return self._send_json({"status": "success", **retention.preview(age, records)})
            result = retention.apply(age, records, confirm_delete=d.get("confirm_delete") is True)
        except ValueError as e:
            return self._send_json({"status": "error", "message": str(e)}, 400)
        except ConfirmationRequired as e:
            return self._send_json({
                "status": "confirmation_required",
                "would_delete": e.would_delete,
                "message": f"{e.would_delete:,} records would be permanently deleted.",
            }, 409)
        except Exception as e:
            logger.error("Error saving query history settings: %s", e)
            return self._send_json({"status": "error", "message": "Could not save history settings"}, 500)
        record_event = getattr(getattr(self._app().resolver, "operational_log", None), "record_event", None)
        if callable(record_event):
            record_event("policy_change", f"Query history limits set to {age} days and {records:,} records", severity="NOTICE")
        self._send_json({"status": "success", "would_delete": result["would_delete"], **retention.status()})

    def serve_24h_chart_api(self):
        """Return today's local-clock day in 10-minute buckets."""
        now = time.time()
        local_now = time.localtime(now)
        local_midnight = time.mktime((
            local_now.tm_year, local_now.tm_mon, local_now.tm_mday,
            0, 0, 0, local_now.tm_wday, local_now.tm_yday, -1,
        ))
        window_start = local_midnight
        window_end = time.mktime((
            local_now.tm_year, local_now.tm_mon, local_now.tm_mday + 1,
            0, 0, 0, 0, 0, -1,
        ))
        bucket_count = int((window_end - window_start) / 600)
        user = self._current_user()
        params = [window_start, window_start, window_end]
        ip_clause = ""
        if self._is_scoped_readonly(user):
            assigned_ips = self._assigned_ip_set(user)
            query_ips = set(assigned_ips)
            query_ips.update(f"::ffff:{ip}" for ip in assigned_ips if "." in ip)
            if query_ips:
                placeholders = ",".join("?" for _ in query_ips)
                ip_clause = f" AND LOWER(client_ip) IN ({placeholders})"
                params.extend(sorted(query_ips))
            else:
                ip_clause = " AND 0"

        rows = []
        try:
            with closing(self._get_conn()) as conn:
                rows = conn.execute(
                    "SELECT CAST((timestamp - ?) / 600 AS INTEGER) AS bucket_index, "
                    "CASE WHEN LOWER(action) = 'blocked' THEN 'block_static' ELSE 'allow' END AS action_key, "
                    "LOWER(COALESCE(client_ip, '')) AS client_ip, COUNT(*) AS qty "
                    "FROM query_history WHERE timestamp >= ? AND timestamp < ? "
                    "AND client_ip IS NOT NULL AND client_ip != ''" + ip_clause +
                    " GROUP BY bucket_index, action_key, LOWER(client_ip)",
                    tuple(params)
                ).fetchall()
        except Exception as e:
            logger.error("Error reading 24-hour dashboard chart history: %s", e)
            return self._send_json({"server_time": now, "hours": [], "rows": [], "error": "Chart history unavailable"}, 500)

        buckets = list(range(bucket_count))
        self._send_json({
            "server_time": now,
            "window_start": window_start,
            "window_end": window_end,
            "local_date": time.strftime("%Y-%m-%d", local_now),
            "timezone": time.tzname[time.localtime(now).tm_isdst > 0],
            "bucket_minutes": 10,
            "buckets": buckets,
            # Set when the record limit has removed some of today's history.
            "history_cut_ts": self._history_cut_since(window_start),
            "hour_marks": [
                {"bucket_index": index, "label": time.strftime("%H:%M", time.localtime(window_start + index * 600))}
                for index in range(0, bucket_count, 6)
            ],
            "rows": [dict(row) for row in rows],
        })

    def serve_rankings_api(self, category, domain=""):
        action = {
            "blockedDomains": "blocked",
            "allowedDomains": "allowed",
        }.get(str(category or ""))
        if not action:
            return self._send_json({"status": "error", "message": "Unknown ranking category"}, 400)

        app = self._app()
        if not app or not hasattr(app, "resolver"):
            return self._send_json({"status": "error", "message": "DNS resolver is unavailable"}, 503)

        cur_user = self._current_user()
        domain = str(domain or "").strip().lower().strip(".")
        if domain:
            if len(domain) > 253:
                return self._send_json({"status": "error", "message": "Domain name is too long"}, 400)
            action_clause = "(LOWER(action) LIKE 'block%' OR LOWER(action) IN ('deny', 'denied'))" if action == "blocked" else "LOWER(action) IN ('allow', 'allowed', 'guard')"
            params = [domain]
            ip_clause = ""
            if self._is_scoped_readonly(cur_user):
                query_ips = set(self._assigned_ip_set(cur_user))
                query_ips.update(f"::ffff:{ip}" for ip in tuple(query_ips) if "." in ip)
                if not query_ips:
                    return self._send_json({"category": category, "domain": domain, "clients": []})
                placeholders = ",".join("?" for _ in query_ips)
                ip_clause = f" AND LOWER(TRIM(client_ip)) IN ({placeholders})"
                params.extend(sorted(query_ips))
            try:
                with closing(self._get_conn()) as conn:
                    rows = conn.execute(
                        "SELECT LOWER(TRIM(client_ip)) AS client_ip, COUNT(*) AS count FROM query_history "
                        "WHERE LOWER(TRIM(domain, '.')) = ? AND " + action_clause +
                        " AND TRIM(COALESCE(client_ip, '')) <> ''" + ip_clause +
                        " GROUP BY LOWER(TRIM(client_ip)) ORDER BY count DESC, client_ip ASC",
                        tuple(params),
                    ).fetchall()
                self._send_json({"category": category, "domain": domain, "clients": [dict(row) for row in rows]})
            except Exception as e:
                logger.error("Unable to read per-client domain rankings: %s", e)
                self._send_json({"status": "error", "message": "Unable to load clients for this domain"}, 500)
            return

        if self._is_scoped_readonly(cur_user):
            assigned_ips = self._assigned_ip_set(cur_user)
            query_ips = set(assigned_ips)
            for ip in assigned_ips:
                if "." in ip:
                    query_ips.add(f"::ffff:{ip}")
            placeholders = ",".join("?" for _ in query_ips)
            comparison = "LOWER(action) = 'blocked'" if action == "blocked" else "LOWER(action) = 'allowed'"
            try:
                with closing(self._get_conn()) as conn:
                    rows = conn.execute(
                        f"SELECT LOWER(TRIM(domain)) AS domain, COUNT(*) AS count FROM query_history "
                        f"WHERE LOWER(client_ip) IN ({placeholders}) AND {comparison} "
                        "AND TRIM(COALESCE(domain, '')) <> '' GROUP BY LOWER(TRIM(domain)) "
                        "ORDER BY count DESC, domain ASC",
                        tuple(sorted(query_ips)),
                    ).fetchall()
                rankings = [dict(row) for row in rows]
            except Exception as e:
                logger.error("Unable to read scoped domain rankings: %s", e)
                rankings = []
        else:
            rankings = app.resolver.telemetry_engine.get_domain_action_rankings(action)
        self._send_json({"category": category, "rankings": rankings or []})

    def serve_telemetry_api(self):
        app = self._app()
        cur_user = self._current_user()
        scoped_user = self._is_scoped_readonly(cur_user)
        vitals_snap = app.resolver.get_telemetry_vitals_snapshot() if (app and hasattr(app, "resolver")) else {
            "latest": {}, "query_actions_history": [], "client_activity_history": [], "anomalies": []
        }
        if scoped_user:
            cm = self._get_client_manager()
            raw_map = cm.get_ip_client_map(active_window_sec=900.0)
            ip_map = self._scope_ip_map(cur_user, raw_map)
            allowed_ips = set(ip_map) | self._assigned_ip_set(cur_user)
            action_history, client_history = self._scoped_chart_histories(app.resolver, allowed_ips, ip_map) if app and hasattr(app, "resolver") else ([], [])
            vitals_snap["query_actions_history"] = action_history
            vitals_snap["client_activity_history"] = client_history
            self._apply_scoped_live_rates(
                vitals_snap.setdefault("latest", {}), action_history, client_history
            )
            vitals_snap["anomalies"] = []
        self._send_json({
            "server_time": time.time(),
            "uptime_seconds": self._get_uptime_seconds(),
            "telemetry": vitals_snap.get("latest") or {},
            "query_actions_history": vitals_snap.get("query_actions_history") or [],
            "client_activity_history": vitals_snap.get("client_activity_history") or [],
            "anomalies": vitals_snap.get("anomalies") or [],
        })

    def handle_telemetry_action(self, d):
        app = self._app()
        if not app or not hasattr(app, "resolver"):
            return self._send_json({"status": "error", "message": "Resolver unavailable"}, 503)
        aid = (d.get("id") or d.get("anomaly_id") or "").strip()
        if aid:
            app.resolver.dismiss_anomaly(aid)
        vitals_snap = app.resolver.get_telemetry_vitals_snapshot()
        self._send_json({
            "status": "success",
            "anomalies": vitals_snap.get("anomalies") or [],
        })

    def serve_blocklists_api(self):
        bm = self._get_blocklist_manager()
        cm = self._get_client_manager()
        all_sources = bm.get_sources()
        shield_status = bm.get_update_status()
        self._send_json({
            "sources": all_sources,
            "groups": cm.get_all_groups(),
            "curated": [s for s in all_sources if s.get("is_builtin")],
            "custom": [s for s in all_sources if not s.get("is_builtin")],
            "total_rules": bm.get_total_rules(),
            "pending_changes": shield_status.get("pending_changes", 0),
            "shield": shield_status,
            "gravity": shield_status,
            "auto_update": bm.get_auto_update_config(),
        })

    def handle_blocklist_action(self, d):
        a = (d.get("action") or "").strip().lower()
        bm = self._get_blocklist_manager()
        if a not in ("sync", "update", "force_refresh") and bm.get_update_status().get("updating"):
            return self._send_json({
                "status": "error",
                "message": "Shield is updating. Wait for the update to finish before changing blocklist settings.",
            }, 409)

        if a == "auto_update":
            try:
                config = bm.configure_auto_update(d.get("enabled"), d.get("interval_hours", 24))
            except ValueError as exc:
                return self._send_json({"status": "error", "message": str(exc)}, 400)
            return self._send_json({"status": "success", "auto_update": config})
        elif a in ("sync", "update", "force_refresh"):
            force_flag = bool(d.get("force_refresh")) or (a == "force_refresh")
            started, status = bm.start_background_update(force_refresh=force_flag)
            all_sources = bm.get_sources()
            self._send_json({
                "status": "started" if started else "already_running",
                "sources": all_sources,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status
            }, st=202)
        elif a == "clear_logs":
            bm.clear_logs()
            status = bm.get_update_status()
            self._send_json({"status": "success", "shield": status, "gravity": status})
        elif a == "add":
            url = (d.get("url") or "").strip()
            name = (d.get("name") or "").strip()
            category = (d.get("category") or "Custom").strip()
            ok, code, msg, meta = bm.add_custom_source_staged(name, url, category=category)
            all_sources = bm.get_sources()
            status = bm.get_update_status()
            if not ok:
                http_code = 409 if code.startswith("duplicate") else 400
                return self._send_json({
                    "status": code,
                    "message": msg,
                    "duplicate": meta,
                    "sources": all_sources,
                    "curated": [s for s in all_sources if s.get("is_builtin")],
                    "custom": [s for s in all_sources if not s.get("is_builtin")],
                    "total_rules": bm.get_total_rules(),
                    "pending_changes": status.get("pending_changes", 0),
                    "shield": status,
                    "gravity": status
                }, http_code)
            self._send_json({
                "status": "success",
                "message": msg,
                "added": meta,
                "sources": all_sources,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status
            })
        elif a in ("set_groups", "target_groups"):
            try:
                src_id = int(d.get("id"))
            except (TypeError, ValueError):
                return self._send_json({"status": "error", "message": "A valid feed ID is required"}, 400)
            groups = self._get_client_manager().get_all_groups()
            ok, result = bm.set_source_groups_staged(
                src_id, d.get("target_group_ids"), [group["id"] for group in groups]
            )
            if not ok:
                return self._send_json({"status": "error", "message": result}, 400)
            all_sources = bm.get_sources()
            status = bm.get_update_status()
            self._send_json({
                "status": "success",
                "message": (
                    "Target groups are unchanged."
                    if not result.get("changed")
                    else (
                        "Target groups saved as a staged change. They take effect after Sync Shield completes."
                        if result.get("pending_sync")
                        else "Target groups saved. This feed is disabled, so no sync is needed until you enable it."
                    )
                ),
                "sources": all_sources,
                "groups": groups,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status,
            })
        elif a == "toggle":
            enabled = int(bool(d.get("enabled")))
            src_id = int(d["id"])
            ok, msg = bm.toggle_source_staged(src_id, enabled)
            if not ok:
                return self._send_json({"status": "error", "message": msg}, 404)
            status = bm.get_update_status()
            all_sources = bm.get_sources()
            self._send_json({
                "status": "success",
                "message": f"{'Enabled' if enabled else 'Disabled'} {msg} (Pending Sync)",
                "sources": all_sources,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status
            })
        elif a in ("rename", "edit", "update_label"):
            src_id = int(d["id"])
            new_name = (d.get("name") or d.get("label") or "").strip()
            ok, msg = bm.update_custom_source_label(src_id, new_name)
            if not ok:
                return self._send_json({"status": "error", "message": msg}, 400)
            status = bm.get_update_status()
            all_sources = bm.get_sources()
            self._send_json({
                "status": "success",
                "message": f"Updated label to \"{msg}\"",
                "sources": all_sources,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status
            })
        elif a == "delete":
            src_id = int(d["id"])
            ok, msg = bm.delete_custom_source_staged(src_id)
            if not ok:
                return self._send_json({"status": "error", "message": msg}, 400)
            all_sources = bm.get_sources()
            status = bm.get_update_status()
            self._send_json({
                "status": "success",
                "message": f"Removed \"{msg}\" (Pending Sync)",
                "sources": all_sources,
                "curated": [s for s in all_sources if s.get("is_builtin")],
                "custom": [s for s in all_sources if not s.get("is_builtin")],
                "total_rules": bm.get_total_rules(),
                "pending_changes": status.get("pending_changes", 0),
                "shield": status,
                "gravity": status
            })
        else:
            self._send_json({"status": "error", "message": "Unknown action"}, 400)

    def serve_whitelist_api(self):
        try:
            cm = self._get_client_manager()
            entries = self._sync_custom_rules_db_and_guards()
            self._send_json({
                "entries": entries,
                "groups": cm.get_all_groups(),
                "services": get_service_catalog_public(),
                "custom": [e["pattern"] for e in entries if e.get("rule_action") == "allow"]
            })
        except Exception as e:
            logger.error("Error serving custom rules API: %s", e)
            self._send_json({"entries": [], "groups": [], "services": [], "custom": [], "error": str(e)}, 500)

    def handle_whitelist_action(self, d):
        cm = self._get_client_manager()
        a = (d.get("action") or "").strip().lower()
        dom = (d.get("domain") or d.get("pattern") or "").strip()
        gids = self._resolve_rule_group_ids(d.get("group_ids"), d.get("group_id"))

        rule_act = (d.get("rule_action") or ("block" if a == "block" else "allow")).strip().lower()
        src = (d.get("source") or ("Custom Block Rule" if rule_act == "block" else "Custom Allow Rule")).strip()
        try:
            if a in ("add", "set", "toggle", "allow", "block", "reassign_group", "set_groups") and dom:
                ok, msg = self._set_custom_rule_entry(
                    dom,
                    rule_action=rule_act,
                    source=src,
                    group_ids=gids
                )
                if not ok:
                    return self._send_json({"status": "error", "message": msg}, 400)
            elif a in ("remove", "delete") and dom:
                self._remove_custom_rule_entry(dom)
                with closing(self._get_conn()) as conn:
                    with conn:
                        conn.execute(
                            "UPDATE verdicts SET enabled = 1 WHERE LOWER(domain) = ? OR LOWER(domain) = ?",
                            (dom.lower().rstrip("."), f"*.{dom.lower().rstrip('.').lstrip('*.')}")
                        )
            entries = self._sync_custom_rules_db_and_guards()
            self._send_json({
                "status": "success",
                "entries": entries,
                "groups": cm.get_all_groups(),
                "services": get_service_catalog_public(),
                "custom": [e["pattern"] for e in entries if e.get("rule_action") == "allow"]
            })
        except Exception as e:
            logger.error("Error handling custom domain rule action: %s", e)
            self._send_json({"status": "error", "message": str(e)}, 500)

    def serve_verdicts_api(self):
        try:
            app = self._app()
            cm = self._get_client_manager()
            ai_group_ids = [1]
            if app and getattr(app, "resolver", None):
                ai_group_ids = app.resolver.get_ai_blocklist_group_ids()
            with closing(self._get_conn()) as conn:
                self._ensure_state_tables(conn)
                rows = conn.execute(
                    "SELECT domain, category, confidence, reason, updated_at, COALESCE(enabled, 1) AS enabled "
                    "FROM verdicts "
                    "WHERE LOWER(category) NOT IN ('legitimate', 'safe', 'allow', 'benign') "
                    "ORDER BY updated_at DESC LIMIT 1000"
                ).fetchall()
                out = []
                for r in rows:
                    d = dict(r)
                    d["type"] = "Wildcard" if (d.get("domain") or "").startswith("*.") else "Exact"
                    d["enabled"] = bool(d["enabled"])
                    out.append(d)
            self._send_json({
                "verdicts": out,
                "target_group_ids": ai_group_ids,
                "groups": cm.get_all_groups(),
            })
        except Exception as e:
            logger.error("Error serving verdicts API: %s", e)
            self._send_json({"verdicts": [], "error": str(e)})

    def serve_domain_review_api(self):
        try:
            ai_config = self._read_experimental_ai_config()
            if not ai_config["gemini_api_key_set"] or not ai_config["ai_enabled"]:
                return self._send_json({
                    "status": "success", "enabled": False, "domains": [],
                    "message": "Save a Gemini API key and turn on Experimental AI to enable automatic Domain Review."
                })
            insights = self._get_domain_insights()
            blocklists = self._get_blocklist_manager()
            guards = self._get_guards()
            def currently_blocked(domain):
                if blocklists.is_blocked(domain):
                    return True
                is_custom_block, _ = guards.match_custom_block_only(domain, active_group_ids=[1])
                return is_custom_block
            self._send_json({"domains": insights.list_unknown_domains(is_currently_blocked=currently_blocked), "status": "success", "enabled": True})
        except Exception as e:
            logger.error("Error serving domain review queue: %s", e)
            self._send_json({"status": "error", "message": "Could not load Domain Review."}, 500)

    def handle_domain_review_action(self, d):
        ai_config = self._read_experimental_ai_config()
        if not ai_config["gemini_api_key_set"] or not ai_config["ai_enabled"]:
            return self._send_json({"status": "error", "message": "Save a Gemini API key and turn on Experimental AI to enable Domain Review."}, 403)
        insights = self._get_domain_insights()
        action = str(d.get("action") or "").strip().lower()
        domain = insights.normalize(d.get("domain"))
        if not domain or not insights._eligible(domain):
            return self._send_json({"status": "error", "message": "Enter a valid, unprotected domain."}, 400)
        if action == "dismiss":
            state = "dismissed"
        elif action == "restore":
            state = "review"
        elif action in ("block", "allow"):
            state = "resolved"
        else:
            return self._send_json({"status": "error", "message": "Unsupported Domain Review action."}, 400)
        if action in ("block", "allow"):
            # Apply the operator's decision as an ordinary domain rule, independent of Experimental AI.
            ok, result = self._set_custom_rule_entry(domain, rule_action=action, source="Domain Review", group_ids=[1])
            if not ok:
                return self._send_json({"status": "error", "message": str(result)}, 400)
            self._sync_custom_rules_db_and_guards()
        with closing(self._get_conn()) as conn, conn:
            conn.execute("""INSERT INTO domain_insights(domain,state,enrichment_status,evidence_json,updated_at)
                VALUES(?,?,'not_requested','{}',?) ON CONFLICT(domain) DO UPDATE SET state=excluded.state, updated_at=excluded.updated_at""",
                         (domain, state, time.time()))
        self._send_json({"status": "success", "domain": domain, "state": state})

    def handle_verdict_action(self, d):
        app = self._app()
        a = d.get("action")
        if a in ("set_target_groups", "set_groups"):
            if not app or not getattr(app, "resolver", None):
                return self._send_json({"status": "error", "message": "AI Blocklist group settings are unavailable"}, 503)
            saved, result = app.resolver.save_ai_blocklist_group_ids(d.get("group_ids"))
            if not saved:
                return self._send_json({"status": "error", "message": result}, 400)
            self._send_json({
                "status": "success",
                "target_group_ids": result,
                "groups": self._get_client_manager().get_all_groups(),
                "message": "AI Blocklist target groups saved and applied immediately.",
            })
            return
        dom = (d.get("domain") or "").strip().lower().rstrip(".")
        cat = (d.get("category") or "").strip().lower()
        src = (d.get("source") or "Allowed via Experimental AI").strip()
        if a == "clear_history":
            # Runs on its own connection, in step with the automatic purge.
            retention = self._history_retention()
            if retention is not None:
                retention.clear_all()
            else:
                with closing(self._get_conn()) as conn, conn:
                    conn.execute("DELETE FROM query_history")
                if app and hasattr(app, "resolver"):
                    app.resolver.clear_telemetry_history()
        if a == "allow" and dom:
            # This saves the rule on its own connection and disables the matching AI
            # verdict. SQLite allows one writer, so it must not run inside another
            # write transaction: it would wait on that transaction until it timed out.
            ok, result = self._set_custom_rule_entry(dom, rule_action="allow", source=src, group_ids=[1])
            if not ok:
                return self._send_json({"status": "error", "message": str(result)}, 400)
        with closing(self._get_conn()) as conn:
            with conn:
                self._ensure_state_tables(conn)
                if a == "block" and dom:
                    self._remove_custom_rule_entry(dom)
                    if dom.startswith("*."):
                        self._remove_custom_rule_entry(dom[2:])
                    existing = conn.execute("SELECT category FROM verdicts WHERE domain = ?", (dom,)).fetchone()
                    if existing and (existing["category"] or "").lower() not in ("legitimate", "safe", "allow", "benign"):
                        conn.execute(
                            "UPDATE verdicts SET enabled = 1, updated_at = strftime('%s','now') WHERE domain = ?",
                            (dom,)
                        )
                    else:
                        block_cat = cat if cat and cat not in ("legitimate", "safe", "allow", "benign") else "manual_block"
                        conn.execute(
                            "INSERT OR REPLACE INTO verdicts (domain, category, confidence, reason, updated_at, enabled) "
                            "VALUES (?, ?, 100, 'Manual block', strftime('%s','now'), 1)",
                            (dom, block_cat)
                        )
                elif a == "delete" and dom:
                    conn.execute("DELETE FROM verdicts WHERE domain = ?", (dom,))
                elif a in ("purge_verdicts", "flush_verdicts"):
                    conn.execute("DELETE FROM verdicts")

        if app and hasattr(app, "resolver"):
            app.resolver.invalidate_verdict_cache()

        self._send_json({"status": "success"})

    def _get_protection_state(self, fast_in_memory=False):
        now = time.time()
        app = self._app()
        if fast_in_memory and app and hasattr(app, "resolver"):
            with app.resolver._state_lock:
                prot_enabled = bool(app.resolver._protection_enabled)
                ai_enabled = bool(app.resolver._ai_enabled)
                raw_until = app.resolver._disabled_until
                disabled_until = int(float(raw_until)) if raw_until is not None else None
                if not prot_enabled and disabled_until is not None and now >= disabled_until:
                    prot_enabled = True
                    disabled_until = None
                    app.resolver._protection_enabled = True
                    app.resolver._disabled_until = None
            rem = max(0, int(disabled_until - now)) if (not prot_enabled and disabled_until is not None) else None
            return {
                "protection_enabled": prot_enabled,
                "enabled": prot_enabled,
                "disabled": not prot_enabled,
                "disabled_until": disabled_until,
                "remaining": rem,
                "ai_enabled": ai_enabled
            }

        try:
            with closing(self._get_conn()) as conn:
                self._ensure_state_tables(conn)
                row = conn.execute(
                    "SELECT protection_enabled, disabled_until, COALESCE(ai_enabled, 0) AS ai_enabled FROM system_state WHERE id = 1"
                ).fetchone()

                prot_enabled = bool(row["protection_enabled"]) if row else True
                ai_enabled = bool(row["ai_enabled"]) if row else False
                raw_until = row["disabled_until"] if row else None
                disabled_until = int(float(raw_until)) if raw_until is not None else None

                if not prot_enabled and disabled_until is not None:
                    if now >= disabled_until:
                        prot_enabled = True
                        disabled_until = None
                        with conn:
                            conn.execute("UPDATE system_state SET protection_enabled = 1, disabled_until = NULL WHERE id = 1")
                            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('protection_enabled', '1')")
                            conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('disabled_until', '')")

                if app:
                    app.protection_until = (disabled_until if disabled_until else float("inf")) if not prot_enabled else 0
                    if hasattr(app, "resolver"):
                        app.resolver.update_runtime_flags(
                            protection_enabled=prot_enabled,
                            disabled_until=disabled_until,
                            ai_enabled=ai_enabled
                        )

                rem = max(0, int(disabled_until - now)) if (not prot_enabled and disabled_until is not None) else None
                return {
                    "protection_enabled": prot_enabled,
                    "enabled": prot_enabled,
                    "disabled": not prot_enabled,
                    "disabled_until": disabled_until,
                    "remaining": rem,
                    "ai_enabled": ai_enabled
                }
        except Exception as e:
            logger.error("Error reading protection state: %s", e)
            return {
                "protection_enabled": True,
                "enabled": True,
                "disabled": False,
                "disabled_until": None,
                "remaining": None,
                "ai_enabled": False
            }

    def _set_protection_state(self, enabled=None, disabled_until=None, ai_enabled=None):
        app = self._app()
        if app and hasattr(app, "resolver"):
            app.resolver.update_runtime_flags(
                protection_enabled=enabled,
                disabled_until=disabled_until,
                ai_enabled=ai_enabled
            )

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    self._ensure_state_tables(conn)
                    if enabled is not None:
                        en_int = 1 if enabled else 0
                        until_val = float(disabled_until) if (not enabled and disabled_until is not None) else None
                        conn.execute(
                            "UPDATE system_state SET protection_enabled = ?, disabled_until = ? WHERE id = 1",
                            (en_int, until_val)
                        )
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('protection_enabled', ?)", (str(en_int),))
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('disabled_until', ?)", (str(int(until_val)) if until_val is not None else "",))
                    if ai_enabled is not None:
                        ai_int = 1 if ai_enabled else 0
                        conn.execute("UPDATE system_state SET ai_enabled = ? WHERE id = 1", (ai_int,))
        except Exception as e:
            logger.error("Error saving protection/AI state: %s", e)
        return self._get_protection_state(fast_in_memory=True)

    def handle_protection_action(self, d):
        now = int(time.time())
        action = d.get("action")

        new_prot = None
        until_ts = None
        new_ai = None

        if "ai_enabled" in d and d["ai_enabled"] is not None:
            new_ai = bool(d["ai_enabled"])
        elif action == "enable_ai":
            new_ai = True
        elif action == "disable_ai":
            new_ai = False

        if new_ai is not None:
            self._persist_experimental_ai_config(ai_enabled=new_ai)

        if action == "enable" or d.get("protection_enabled") is True or d.get("enabled") is True:
            new_prot = True
            until_ts = None
        elif action == "disable" or d.get("protection_enabled") is False or d.get("enabled") is False or "seconds" in d or "disabled_until" in d:
            new_prot = False
            if d.get("disabled_until") is not None:
                u = int(float(d["disabled_until"]))
                until_ts = u if u > now else (now + max(1, u))
            elif d.get("seconds") is not None and int(float(d["seconds"])) > 0:
                until_ts = now + max(1, int(float(d["seconds"])))

        if new_prot is not None or new_ai is not None:
            res = self._set_protection_state(enabled=new_prot, disabled_until=until_ts, ai_enabled=new_ai)
        else:
            res = self._get_protection_state(fast_in_memory=True)

        exp_cfg = self._read_experimental_ai_config()
        self._send_json({
            "status": "success",
            "protection": res,
            "protection_enabled": res["protection_enabled"],
            "ai_enabled": res["ai_enabled"],
            "gemini_api_key_set": exp_cfg["gemini_api_key_set"],
            "ai_lazy_loaded": exp_cfg["ai_lazy_loaded"],
            "disabled_until": res["disabled_until"],
            "remaining": res["remaining"]
        })

    def _get_emergency_policy_engine(self):
        app = self._app()
        resolver = getattr(app, "resolver", None) if app else None
        return getattr(resolver, "policy_engine", None) if resolver else None

    def serve_emergency_lock_status(self):
        policy_engine = self._get_emergency_policy_engine()
        if policy_engine is None:
            return self._send_json({"active": False, "triggered_at": None, "expires_at": None,
                                    "remaining_seconds": 0, "server_time": time.time()})
        self._send_json(policy_engine.get_emergency_lock_status())

    def handle_emergency_lock_enable(self):
        policy_engine = self._get_emergency_policy_engine()
        if policy_engine is None:
            return self._send_json({"status": "error", "message": "Emergency DNS Lock is unavailable"}, 503)
        status = policy_engine.enable_emergency_lock()
        status["status"] = "success"
        self._send_json(status)

    def handle_emergency_lock_disable(self):
        policy_engine = self._get_emergency_policy_engine()
        if policy_engine is None:
            return self._send_json({"status": "error", "message": "Emergency DNS Lock is unavailable"}, 503)
        status = policy_engine.disable_emergency_lock()
        status["status"] = "success"
        self._send_json(status)

    def serve_settings_api(self):
        app = self._app()
        meta_vals = {}
        try:
            with closing(self._get_conn()) as conn:
                self._ensure_state_tables(conn)
                meta_vals = dict(conn.execute("SELECT key, value FROM meta").fetchall())
        except Exception:
            pass

        default_ip = _detect_local_ip()
        server_ip = (
            getattr(app, "server_ip", None)
            or meta_vals.get("server_ip")
            or default_ip
        )
        aggression = (
            getattr(app.engine, "aggression", None) if (app and hasattr(app, "engine")) else None
        ) or int(meta_vals.get("aggression") or 7)
        model = (
            getattr(app.engine, "model", None) if (app and hasattr(app, "engine")) else None
        ) or meta_vals.get("model") or "gemini-3.5-flash-lite"

        if app and hasattr(app, "resolver"):
            dns_cfg = app.resolver.get_dns_settings()
        else:
            dns_cfg = dict(DEFAULT_DNS_SETTINGS)
            dns_cfg["active_upstreams"] = ["1.1.1.1", "8.8.8.8"]
            dns_cfg["upstream"] = "1.1.1.1, 8.8.8.8"
            dns_cfg["upstream_dns"] = "1.1.1.1, 8.8.8.8"
            dns_cfg["presets_catalog"] = list(UPSTREAM_PRESETS.values())
            dns_cfg["cache_stats"] = {"size": 0, "max_entries": 10000, "hits": 0, "misses": 0, "optimistic_hits": 0, "hit_rate": 0.0}

        exp_cfg = self._read_experimental_ai_config()
        resp = dict(dns_cfg)
        resp.update({
            "server_ip": server_ip,
            "aggression": int(aggression),
            "model": model,
            "ai_model": model,
            "gemini_api_key_set": exp_cfg["gemini_api_key_set"],
            "ai_enabled": exp_cfg["ai_enabled"],
            "ai_lazy_loaded": exp_cfg["ai_lazy_loaded"],
        })
        self._send_json(resp)

    def serve_security_api(self):
        app = self._app()
        if app and hasattr(app, "resolver"):
            sec = app.resolver.get_security_status()
            dns_cfg = app.resolver.get_dns_settings()
        else:
            sec = {}
            dns_cfg = dict(DEFAULT_DNS_SETTINGS)
        resp = dict(dns_cfg)
        resp["security"] = sec
        resp.update(sec)
        self._send_json(resp)

    def handle_security_action(self, d):
        app = self._app()
        if not app or not hasattr(app, "resolver"):
            return self._send_json({"status": "error", "message": "Resolver unavailable"}, 503)

        action = (d.get("action") or "save").strip().lower()
        if action in ("verify_upstreams", "verify", "test_upstreams"):
            setting_keys = {
                "bind_mode", "custom_subnet_cidrs", "geo_lock_enabled", "allowed_country_code",
                "geo_strict_mode", "upstream_protocol", "custom_dot_sni", "custom_doh_url",
                "upstream_presets", "custom_upstreams"
            }
            if any(k in d for k in setting_keys):
                ok, res = app.resolver.save_dns_settings(d)
                if not ok:
                    return self._send_json({"status": "error", "message": res}, 400)
            sec = app.resolver.verify_upstreams_now(probe_latency=True)
            dns_cfg = app.resolver.get_dns_settings()
            out = dict(dns_cfg)
            out["status"] = "success"
            out["security"] = sec
            out.update(sec)
            return self._send_json(out)

        ok, res = app.resolver.save_dns_settings(d)
        if not ok:
            return self._send_json({"status": "error", "message": res}, 400)
        app.upstream = app.resolver.upstream_ip
        self.serve_security_api()

    def handle_settings_action(self, d):
        app = self._app()
        action = (d.get("action") or "").strip().lower()

        if action == "flush_dns_cache":
            if app and hasattr(app, "resolver"):
                cstats = app.resolver.flush_dns_cache()
            else:
                cstats = {"size": 0, "max_entries": 10000, "hits": 0, "misses": 0, "optimistic_hits": 0, "hit_rate": 0.0}
            return self._send_json({"status": "success", "cache_stats": cstats})

        if action in ("verify_upstreams", "verify"):
            return self.handle_security_action(d)

        try:
            with closing(self._get_conn()) as conn:
                with conn:
                    self._ensure_state_tables(conn)
                    if "aggression" in d and d["aggression"] is not None:
                        agg = max(1, min(10, int(float(d["aggression"]))))
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('aggression', ?)", (str(agg),))
                        if app:
                            app.aggression = agg
                            if hasattr(app, "engine"):
                                app.engine.aggression = agg

                    model_val = (d.get("model") or d.get("ai_model") or "").strip()
                    if model_val:
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('model', ?)", (model_val,))
                        if app:
                            app.model = model_val
                            if hasattr(app, "engine"):
                                app.engine.model = model_val

                    srv_ip = (d.get("server_ip") or "").strip()
                    if srv_ip:
                        conn.execute("INSERT OR REPLACE INTO meta (key, value) VALUES ('server_ip', ?)", (srv_ip,))
                        if app:
                            app.server_ip = srv_ip
                            if hasattr(app, "resolver"):
                                app.resolver.server_ip = srv_ip

            if "gemini_api_key" in d or "ai_enabled" in d:
                raw_k = d.get("gemini_api_key") if "gemini_api_key" in d else None
                raw_en = bool(d.get("ai_enabled")) if "ai_enabled" in d else None
                if raw_en is True:
                    effective_k = (raw_k if raw_k is not None else self._read_experimental_ai_config()["gemini_api_key"]).strip()
                    if not effective_k:
                        return self._send_json({
                            "status": "error",
                            "message": "Enter a Gemini API Key before enabling Experimental AI."
                        }, 400)
                self._persist_experimental_ai_config(api_key=raw_k, ai_enabled=raw_en)

            dns_keys = {
                "upstream_presets", "upstream_protocol", "custom_dot_sni", "custom_doh_url",
                "bind_mode", "custom_subnet_cidrs", "geo_lock_enabled", "allowed_country_code",
                "geo_strict_mode", "custom_upstreams", "upstream", "upstream_dns", "bootstrap_dns",
                "routing_strategy", "conditional_enabled", "conditional_router_ip", "conditional_cidr",
                "conditional_domain", "cache_enabled", "cache_max_entries", "cache_min_ttl",
                "cache_max_ttl", "optimistic_cache", "blocking_mode", "dnssec_enabled", "rate_limit_qps"
            }
            if app and hasattr(app, "resolver") and any(k in d for k in dns_keys):
                ok, res = app.resolver.save_dns_settings(d)
                if not ok:
                    return self._send_json({"status": "error", "message": res}, 400)
                app.upstream = app.resolver.upstream_ip
                with closing(self._get_conn()) as conn:
                    with conn:
                        conn.execute(
                            "INSERT OR REPLACE INTO meta (key, value) VALUES ('upstream', ?)",
                            (", ".join(app.resolver._upstream_servers),)
                        )

            self.serve_settings_api()
        except Exception as e:
            logger.error("Error saving settings: %s", e)
            self._send_json({"status": "error", "message": str(e)}, 500)


WardenDashboardHandler = BastionDashboardHandler


def run_dashboard(port=8080):
    http.server.ThreadingHTTPServer(("0.0.0.0", port), BastionDashboardHandler).serve_forever()
