import base64
import hashlib
import hmac
import ipaddress
import json
import logging
import os
import re
import secrets
import sqlite3
import threading
import time
from contextlib import closing

logger = logging.getLogger("BastionAuth")

_AUTH_SCHEMA_LOCK = threading.RLock()
_INITIALIZED_AUTH_DBS = set()
_PBKDF2_ITERATIONS = 260_000
DEFAULT_SESSION_TTL_SEC = 86400 * 7  # 7 days
_MAC_RE = re.compile(r"^[0-9a-fA-F]{1,2}(?:[:-][0-9a-fA-F]{1,2}){5}$")


def normalize_ip(raw_ip: str) -> str:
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


def normalize_mac(raw_mac: str):
    if not raw_mac:
        return None
    raw = str(raw_mac).strip().lower().replace("-", ":")
    if not _MAC_RE.match(raw):
        return None
    parts = raw.split(":")
    try:
        norm = ":".join(f"{int(p, 16):02x}" for p in parts)
        if norm in ("00:00:00:00:00:00", "ff:ff:ff:ff:ff:ff"):
            return None
        return norm
    except ValueError:
        return None


def _b64url_encode(raw_bytes: bytes) -> str:
    return base64.urlsafe_b64encode(raw_bytes).rstrip(b"=").decode("ascii")


def _b64url_decode(text: str) -> bytes:
    pad = "=" * ((4 - (len(text) % 4)) % 4)
    return base64.urlsafe_b64decode((text + pad).encode("ascii"))


def hash_password(password: str) -> str:
    if not isinstance(password, str) or len(password) < 4:
        raise ValueError("Password must be at least 4 characters")
    salt = secrets.token_bytes(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, _PBKDF2_ITERATIONS)
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt.hex()}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    if not password or not stored_hash:
        return False
    try:
        parts = str(stored_hash).split("$")
        if len(parts) != 4 or parts[0] != "pbkdf2_sha256":
            return False
        iters = int(parts[1])
        salt = bytes.fromhex(parts[2])
        expected = bytes.fromhex(parts[3])
        actual = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, iters)
        return hmac.compare_digest(actual, expected)
    except Exception:
        return False


def _password_version_tag(stored_hash: str) -> str:
    return hashlib.sha256((stored_hash or "").encode("utf-8")).hexdigest()[:12]


def normalize_assigned_devices(raw_devices) -> list:
    items = []
    if isinstance(raw_devices, str):
        parts = [x.strip() for x in raw_devices.replace("\n", ",").split(",")]
    elif isinstance(raw_devices, (list, tuple, set)):
        parts = [str(x).strip() for x in raw_devices]
    else:
        parts = []

    seen = set()
    for p in parts:
        if not p:
            continue
        mac = normalize_mac(p)
        if mac:
            if mac not in seen:
                seen.add(mac)
                items.append(mac)
            continue
        nip = normalize_ip(p)
        if nip:
            if nip not in seen:
                seen.add(nip)
                items.append(nip)
            continue
        low = p.lower()
        if low not in seen:
            seen.add(low)
            items.append(low)
    return items


def assigned_devices_error(raw_devices):
    """
    Returns why a submitted device assignment cannot be saved, or None if it is valid.
    Dashboard data can only be restricted by IP address, so other entries are rejected.
    """
    if raw_devices is None:
        return None
    if isinstance(raw_devices, str):
        parts = raw_devices.replace("\n", ",").split(",")
    elif isinstance(raw_devices, (list, tuple, set)):
        parts = raw_devices
    else:
        return "Assigned devices must be a list of IP addresses"
    for part in parts:
        value = str(part).strip()
        if not value:
            continue
        candidate = value[3:] if value.lower().startswith("ip:") else value
        try:
            ipaddress.ip_address(candidate)
        except ValueError:
            return (
                f"Assigned devices must be IP addresses; '{value[:64]}' is not supported. "
                "MAC addresses and device names cannot be assigned yet."
            )
    return None


class AuthManager:
    COOKIE_NAME = "bastion_session"

    def __init__(self, shield_db_path: str, secret_dir: str | None = None, session_ttl_sec: int = DEFAULT_SESSION_TTL_SEC):
        self.shield_db_path = os.path.abspath(shield_db_path)
        self.session_ttl_sec = max(300, int(session_ttl_sec or DEFAULT_SESSION_TTL_SEC))
        base_dir = secret_dir or os.path.dirname(self.shield_db_path)
        self.secret_path = os.path.join(os.path.abspath(base_dir), "session_secret.key")
        self._secret = self._load_or_create_secret()
        self._login_rate_lock = threading.Lock()
        self._login_failures = {}
        self._ensure_users_table()

    LOGIN_RATE_WINDOW_SEC = 300.0
    LOGIN_RATE_IP_LIMIT = 12
    LOGIN_RATE_IDENTITY_LIMIT = 5
    LOGIN_RATE_MAX_KEYS = 4096

    def _login_rate_keys(self, remote_addr, username):
        ip_key = normalize_ip(remote_addr) or "unknown"
        identity = str(username or "").strip().lower()[:128]
        return (f"ip:{ip_key}", f"identity:{ip_key}:{identity}")

    def _login_is_rate_limited(self, remote_addr, username, now=None):
        now = time.monotonic() if now is None else float(now)
        keys = self._login_rate_keys(remote_addr, username)
        with self._login_rate_lock:
            for key in keys:
                attempts = self._login_failures.get(key, [])
                attempts[:] = [stamp for stamp in attempts if now - stamp < self.LOGIN_RATE_WINDOW_SEC]
                if len(attempts) >= (self.LOGIN_RATE_IDENTITY_LIMIT if key.startswith("identity:") else self.LOGIN_RATE_IP_LIMIT):
                    return True
            return False

    def _record_login_failure(self, remote_addr, username, now=None):
        now = time.monotonic() if now is None else float(now)
        with self._login_rate_lock:
            for key in self._login_rate_keys(remote_addr, username):
                attempts = self._login_failures.setdefault(key, [])
                attempts[:] = [stamp for stamp in attempts if now - stamp < self.LOGIN_RATE_WINDOW_SEC]
                attempts.append(now)
            if len(self._login_failures) > self.LOGIN_RATE_MAX_KEYS:
                oldest = sorted(
                    self._login_failures,
                    key=lambda key: self._login_failures[key][-1] if self._login_failures[key] else 0,
                )[: len(self._login_failures) - self.LOGIN_RATE_MAX_KEYS]
                for key in oldest:
                    self._login_failures.pop(key, None)

    def _clear_login_identity_failures(self, remote_addr, username):
        _ip_key, identity_key = self._login_rate_keys(remote_addr, username)
        with self._login_rate_lock:
            self._login_failures.pop(identity_key, None)

    def _load_or_create_secret(self) -> bytes:
        try:
            os.makedirs(os.path.dirname(self.secret_path), exist_ok=True)
            if os.path.isfile(self.secret_path):
                with open(self.secret_path, "rb") as f:
                    data = f.read()
                if len(data) >= 16:
                    os.chmod(self.secret_path, 0o600)
                    return data
            secret = secrets.token_bytes(32)
            tmp = f"{self.secret_path}.{os.getpid()}.{threading.get_ident()}.{secrets.token_hex(4)}.tmp"
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            try:
                with os.fdopen(fd, "wb") as f:
                    f.write(secret)
                    f.flush()
                    os.fsync(f.fileno())
                os.chmod(tmp, 0o600)
                os.replace(tmp, self.secret_path)
            finally:
                try:
                    os.unlink(tmp)
                except FileNotFoundError:
                    pass
            return secret
        except Exception as e:
            raise RuntimeError(
                f"Cannot securely load or persist the Bastion session signing key at {self.secret_path}: {e}"
            ) from e

    def _conn(self):
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        c = sqlite3.connect(self.shield_db_path, timeout=30.0)
        c.row_factory = sqlite3.Row
        c.execute("PRAGMA journal_mode=WAL;")
        c.execute("PRAGMA synchronous=NORMAL;")
        c.execute("PRAGMA busy_timeout=30000;")
        return c

    def _ensure_users_table(self):
        with _AUTH_SCHEMA_LOCK:
            if self.shield_db_path in _INITIALIZED_AUTH_DBS:
                return
            with closing(self._conn()) as conn:
                with conn:
                    conn.execute("""
                        CREATE TABLE IF NOT EXISTS users (
                            id INTEGER PRIMARY KEY AUTOINCREMENT,
                            username TEXT UNIQUE NOT NULL,
                            display_name TEXT NOT NULL DEFAULT '',
                            password_hash TEXT NOT NULL,
                            role TEXT NOT NULL DEFAULT 'user',
                            assigned_devices TEXT NOT NULL DEFAULT '[]',
                            appearance_theme TEXT NOT NULL DEFAULT 'dark',
                            dashboard_kpi_order TEXT NOT NULL DEFAULT '[]',
                            dashboard_kpi_position TEXT NOT NULL DEFAULT 'right',
                            dashboard_section_order TEXT NOT NULL DEFAULT '["clients","actions","traffic"]',
                            must_change_password INTEGER NOT NULL DEFAULT 0,
                            created_at REAL NOT NULL,
                            last_login REAL DEFAULT NULL
                        )
                    """)
                    user_columns = {str(row["name"]).lower() for row in conn.execute("PRAGMA table_info(users)").fetchall()}
                    if "appearance_theme" not in user_columns:
                        # Empty marks a legacy account whose browser theme should
                        # be adopted once, then saved to that user's account.
                        conn.execute("ALTER TABLE users ADD COLUMN appearance_theme TEXT NOT NULL DEFAULT ''")
                    if "dashboard_kpi_order" not in user_columns:
                        conn.execute("ALTER TABLE users ADD COLUMN dashboard_kpi_order TEXT NOT NULL DEFAULT '[]'")
                    if "dashboard_kpi_position" not in user_columns:
                        conn.execute("ALTER TABLE users ADD COLUMN dashboard_kpi_position TEXT NOT NULL DEFAULT 'right'")
                    if "dashboard_section_order" not in user_columns:
                        conn.execute("ALTER TABLE users ADD COLUMN dashboard_section_order TEXT NOT NULL DEFAULT '[\"clients\",\"actions\",\"traffic\"]'")
                    if "dashboard_layout_version" not in user_columns:
                        # Run once: older installs stored the previous default order, which was
                        # displayed as Client Activity first. Later choices are kept as saved.
                        conn.execute(
                            "UPDATE users SET dashboard_section_order = '[\"clients\",\"actions\",\"traffic\"]' "
                            "WHERE REPLACE(dashboard_section_order, ' ', '') = '[\"actions\",\"clients\",\"traffic\"]'"
                        )
                        conn.execute("ALTER TABLE users ADD COLUMN dashboard_layout_version INTEGER NOT NULL DEFAULT 1")
                    conn.execute("CREATE INDEX IF NOT EXISTS idx_users_username ON users(LOWER(username))")
            _INITIALIZED_AUTH_DBS.add(self.shield_db_path)

    @staticmethod
    def _row_to_public_user(row) -> dict:
        if row is None:
            return {}
        raw_devs = row["assigned_devices"] if "assigned_devices" in row.keys() else "[]"
        try:
            parsed_devs = json.loads(raw_devs) if isinstance(raw_devs, str) else list(raw_devs or [])
        except Exception:
            parsed_devs = []
        if not isinstance(parsed_devs, list):
            parsed_devs = []
        try:
            dashboard_order = json.loads(row["dashboard_kpi_order"] or "[]") if "dashboard_kpi_order" in row.keys() else []
        except Exception:
            dashboard_order = []
        try:
            section_order = json.loads(row["dashboard_section_order"] or '["clients","actions","traffic"]') if "dashboard_section_order" in row.keys() else ["clients", "actions", "traffic"]
        except Exception:
            section_order = ["clients", "actions", "traffic"]
        valid_sections = {"actions", "clients", "traffic"}
        section_order = list(dict.fromkeys(str(key) for key in section_order if str(key) in valid_sections)) if isinstance(section_order, list) else []
        section_order.extend(key for key in ("clients", "actions", "traffic") if key not in section_order)
        valid_dashboard_cards = {"queries", "resolver", "cache", "latency", "blocked", "top_blocked", "top_allowed", "top_client", "rules", "uptime"}
        if not isinstance(dashboard_order, list):
            dashboard_order = []
        dashboard_order = list(dict.fromkeys(str(key) for key in dashboard_order if str(key) in valid_dashboard_cards))[:8]
        return {
            "id": int(row["id"]),
            "username": str(row["username"]),
            "display_name": str(row["display_name"] or row["username"]),
            "role": "admin" if str(row["role"]).lower() == "admin" else "user",
            "assigned_devices": normalize_assigned_devices(parsed_devs),
            "appearance_theme": str(row["appearance_theme"] or "") if "appearance_theme" in row.keys() else "",
            "dashboard_kpi_order": dashboard_order,
            "dashboard_kpi_position": str(row["dashboard_kpi_position"] or "right") if "dashboard_kpi_position" in row.keys() else "right",
            "dashboard_section_order": section_order,
            "must_change_password": bool(int(row["must_change_password"] or 0)),
            "created_at": float(row["created_at"] or 0),
            "last_login": float(row["last_login"]) if row["last_login"] is not None else None,
        }

    def has_any_users(self) -> bool:
        self._ensure_users_table()
        with closing(self._conn()) as conn:
            cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
            return int(cnt or 0) > 0

    def bootstrap_admin(self, username: str, password: str, display_name: str = ""):
        self._ensure_users_table()
        clean_user = (username or "").strip().lower()
        clean_disp = (display_name or "").strip() or (username or "").strip()
        if not clean_user or len(clean_user) < 2:
            return False, "Username must be at least 2 characters"
        if not password or len(password) < 6:
            return False, "Admin password must be at least 6 characters"

        pw_hash = hash_password(password)
        now = time.time()
        try:
            with closing(self._conn()) as conn:
                with conn:
                    existing_cnt = conn.execute("SELECT COUNT(*) FROM users").fetchone()[0]
                    if int(existing_cnt or 0) > 0:
                        return False, "Initial admin account already exists"
                    cur = conn.execute(
                        """
                        INSERT INTO users (username, display_name, password_hash, role, assigned_devices, appearance_theme, dashboard_section_order, must_change_password, created_at, last_login)
                        VALUES (?, ?, ?, 'admin', '[]', 'dark', '[\"clients\",\"actions\",\"traffic\"]', 0, ?, ?)
                        """,
                        (clean_user, clean_disp, pw_hash, now, now),
                    )
                    uid = int(cur.lastrowid)
                    row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(row)
        except sqlite3.IntegrityError:
            return False, "Username already exists"
        except Exception as e:
            logger.error("Bootstrap admin error: %s", e)
            return False, str(e)

    def authenticate(self, username: str, password: str, remote_addr: str = ""):
        self._ensure_users_table()
        clean_user = (username or "").strip().lower()
        if not clean_user or not password:
            self._record_login_failure(remote_addr, clean_user)
            return None
        if self._login_is_rate_limited(remote_addr, clean_user):
            return None
        now = time.time()
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE LOWER(username) = ?", (clean_user,)).fetchone()
            if not row or not verify_password(password, row["password_hash"]):
                self._record_login_failure(remote_addr, clean_user)
                return None
            with conn:
                conn.execute("UPDATE users SET last_login = ? WHERE id = ?", (now, row["id"]))
            updated = conn.execute("SELECT * FROM users WHERE id = ?", (row["id"],)).fetchone()
            self._clear_login_identity_failures(remote_addr, clean_user)
            return self._row_to_public_user(updated)

    def get_user_by_id(self, user_id: int):
        self._ensure_users_table()
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return None
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return self._row_to_public_user(row) if row else None

    def list_users(self) -> list:
        self._ensure_users_table()
        with closing(self._conn()) as conn:
            rows = conn.execute("SELECT * FROM users ORDER BY id ASC").fetchall()
            return [self._row_to_public_user(r) for r in rows]

    def create_user(self, username: str, password: str, role: str = "user", display_name: str = "",
                    assigned_devices=None, must_change_password: bool = False):
        self._ensure_users_table()
        clean_user = (username or "").strip().lower()
        clean_disp = (display_name or "").strip() or (username or "").strip()
        clean_role = "admin" if str(role or "user").strip().lower() == "admin" else "user"
        if not clean_user or len(clean_user) < 2:
            return False, "Username must be at least 2 characters"
        if not password or len(password) < 6:
            return False, "Password must be at least 6 characters"
        devices_error = assigned_devices_error(assigned_devices)
        if devices_error:
            return False, devices_error
        devs_json = json.dumps(normalize_assigned_devices(assigned_devices))
        pw_hash = hash_password(password)
        now = time.time()
        try:
            with closing(self._conn()) as conn:
                with conn:
                    cur = conn.execute(
                        """
                        INSERT INTO users (username, display_name, password_hash, role, assigned_devices, appearance_theme, dashboard_section_order, must_change_password, created_at, last_login)
                        VALUES (?, ?, ?, ?, ?, 'dark', '[\"clients\",\"actions\",\"traffic\"]', ?, ?, NULL)
                        """,
                        (clean_user, clean_disp, pw_hash, clean_role, devs_json, 1 if must_change_password else 0, now),
                    )
                    uid = int(cur.lastrowid)
                    row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(row)
        except sqlite3.IntegrityError:
            return False, f"Username '{clean_user}' already exists"
        except Exception as e:
            return False, str(e)

    def update_user_admin(self, user_id: int, role=None, display_name=None, assigned_devices=None,
                          new_password=None, must_change_password=None):
        self._ensure_users_table()
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return False, "Invalid user id"

        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return False, "User not found"

            next_role = str(row["role"]).lower()
            if role is not None:
                cand_role = "admin" if str(role).strip().lower() == "admin" else "user"
                if next_role == "admin" and cand_role != "admin":
                    admin_cnt = conn.execute("SELECT COUNT(*) FROM users WHERE LOWER(role) = 'admin'").fetchone()[0]
                    if int(admin_cnt or 0) <= 1:
                        return False, "Cannot demote the last remaining administrator"
                next_role = cand_role

            next_disp = str(row["display_name"] or row["username"]) if display_name is None else ((display_name or "").strip() or str(row["username"]))

            if assigned_devices is None:
                next_devs_json = str(row["assigned_devices"] or "[]")
            else:
                devices_error = assigned_devices_error(assigned_devices)
                if devices_error:
                    return False, devices_error
                next_devs_json = json.dumps(normalize_assigned_devices(assigned_devices))

            next_pw_hash = str(row["password_hash"])
            if new_password is not None and str(new_password) != "":
                if len(str(new_password)) < 6:
                    return False, "Password must be at least 6 characters"
                next_pw_hash = hash_password(str(new_password))

            if must_change_password is None:
                next_mcp = int(row["must_change_password"] or 0)
            else:
                next_mcp = 1 if bool(must_change_password) else 0

            with conn:
                conn.execute(
                    """
                    UPDATE users
                    SET display_name = ?, password_hash = ?, role = ?, assigned_devices = ?, must_change_password = ?
                    WHERE id = ?
                    """,
                    (next_disp, next_pw_hash, next_role, next_devs_json, next_mcp, uid),
                )
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(updated)

    def update_own_profile(self, user_id: int, display_name=None, current_password=None, new_password=None):
        self._ensure_users_table()
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return False, "Invalid user id"

        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return False, "User not found"

            next_disp = str(row["display_name"] or row["username"])
            if display_name is not None:
                trimmed = str(display_name).strip()
                if not trimmed:
                    return False, "Display name cannot be empty"
                next_disp = trimmed

            next_pw_hash = str(row["password_hash"])
            next_mcp = int(row["must_change_password"] or 0)

            if new_password is not None and str(new_password) != "":
                if len(str(new_password)) < 6:
                    return False, "New password must be at least 6 characters"
                if not next_mcp:
                    if not current_password or not verify_password(str(current_password), next_pw_hash):
                        return False, "Current password is incorrect"
                next_pw_hash = hash_password(str(new_password))
                next_mcp = 0

            with conn:
                conn.execute(
                    "UPDATE users SET display_name = ?, password_hash = ?, must_change_password = ? WHERE id = ?",
                    (next_disp, next_pw_hash, next_mcp, uid),
                )
                updated = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(updated)

    def update_user_appearance(self, user_id: int, theme_id: str):
        self._ensure_users_table()
        theme = str(theme_id or "").strip().lower()
        valid_themes = {
            "dark", "black", "slate", "ocean", "forest", "purple", "espresso",
            "light", "sand", "sage", "lavender", "rose", "crisp",
        }
        if theme not in valid_themes:
            return False, "Unknown appearance theme"
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return False, "Invalid user id"
        with closing(self._conn()) as conn:
            with conn:
                cur = conn.execute("UPDATE users SET appearance_theme = ? WHERE id = ?", (theme, uid))
                if cur.rowcount != 1:
                    return False, "User not found"
                row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(row)

    def update_user_dashboard_preferences(self, user_id: int, order, position: str, section_order=None):
        self._ensure_users_table()
        valid_cards = {"queries", "resolver", "cache", "latency", "blocked", "top_blocked", "top_allowed", "top_client", "rules", "uptime"}
        if not isinstance(order, list):
            return False, "Invalid dashboard card order"
        order = [str(key) for key in order]
        if not 1 <= len(order) <= 8 or any(key not in valid_cards for key in order) or len(set(order)) != len(order):
            return False, "Choose between 1 and 8 unique dashboard cards"
        position = str(position or "right").strip().lower()
        if position not in {"left", "top", "right", "bottom"}:
            return False, "Invalid dashboard overview position"
        if section_order is not None:
            valid_sections = {"actions", "clients", "traffic"}
            if not isinstance(section_order, list):
                return False, "Invalid dashboard section order"
            section_order = [str(key) for key in section_order]
            if len(section_order) != 3 or set(section_order) != valid_sections:
                return False, "Dashboard sections must contain each section exactly once"
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return False, "Invalid user id"
        with closing(self._conn()) as conn:
            with conn:
                if section_order is None:
                    cur = conn.execute(
                        "UPDATE users SET dashboard_kpi_order = ?, dashboard_kpi_position = ? WHERE id = ?",
                        (json.dumps(order, separators=(",", ":")), position, uid),
                    )
                else:
                    cur = conn.execute(
                        "UPDATE users SET dashboard_kpi_order = ?, dashboard_kpi_position = ?, dashboard_section_order = ? WHERE id = ?",
                        (json.dumps(order, separators=(",", ":")), position, json.dumps(section_order, separators=(",", ":")), uid),
                    )
                if cur.rowcount != 1:
                    return False, "User not found"
                row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            return True, self._row_to_public_user(row)

    def delete_user(self, user_id: int, acting_user_id: int | None = None):
        self._ensure_users_table()
        try:
            uid = int(user_id)
        except (ValueError, TypeError):
            return False, "Invalid user id"
        if acting_user_id is not None and int(acting_user_id) == uid:
            return False, "You cannot delete your own active account"

        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return False, "User not found"
            if str(row["role"]).lower() == "admin":
                admin_cnt = conn.execute("SELECT COUNT(*) FROM users WHERE LOWER(role) = 'admin'").fetchone()[0]
                if int(admin_cnt or 0) <= 1:
                    return False, "Cannot delete the last remaining administrator"
            with conn:
                conn.execute("DELETE FROM users WHERE id = ?", (uid,))
        return True, str(row["username"])

    def create_session_cookie_value(self, user_dict: dict) -> str:
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT password_hash FROM users WHERE id = ?", (int(user_dict["id"]),)).fetchone()
            pw_tag = _password_version_tag(row["password_hash"]) if row else ""
        payload = {
            "uid": int(user_dict["id"]),
            "role": "admin" if str(user_dict.get("role")).lower() == "admin" else "user",
            "pwv": pw_tag,
            "exp": time.time() + self.session_ttl_sec,
        }
        payload_b64 = _b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
        sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
        return f"{payload_b64}.{_b64url_encode(sig)}"

    def verify_session_cookie_value(self, cookie_val: str):
        if not cookie_val or "." not in cookie_val:
            return None
        try:
            payload_b64, sig_b64 = cookie_val.split(".", 1)
            expected_sig = hmac.new(self._secret, payload_b64.encode("ascii"), hashlib.sha256).digest()
            actual_sig = _b64url_decode(sig_b64)
            if not hmac.compare_digest(expected_sig, actual_sig):
                return None
            payload = json.loads(_b64url_decode(payload_b64).decode("utf-8"))
            if float(payload.get("exp") or 0) <= time.time():
                return None
            uid = int(payload.get("uid"))
        except Exception:
            return None

        self._ensure_users_table()
        with closing(self._conn()) as conn:
            row = conn.execute("SELECT * FROM users WHERE id = ?", (uid,)).fetchone()
            if not row:
                return None
            if payload.get("pwv") and payload.get("pwv") != _password_version_tag(row["password_hash"]):
                return None
            return self._row_to_public_user(row)

    @staticmethod
    def user_allows_device(user_ctx: dict, ip: str = "", mac: str = "", label: str = "") -> bool:
        if not user_ctx:
            return False
        if str(user_ctx.get("role")).lower() == "admin":
            return True
        assigned = [str(x).lower() for x in (user_ctx.get("assigned_devices") or []) if str(x).strip()]
        if not assigned:
            return True
        candidates = set()
        nip = normalize_ip(ip)
        if nip:
            candidates.add(nip)
            candidates.add(f"ip:{nip}")
        nmac = normalize_mac(mac)
        if nmac:
            candidates.add(nmac)
        if mac:
            candidates.add(str(mac).strip().lower())
        if label:
            candidates.add(str(label).strip().lower())
        return bool(candidates & set(assigned))
