import json
import logging
import os
import re
import sqlite3
import subprocess
import threading
import time
from contextlib import closing
from core.clients import normalize_ip, canonical_client_key

try:
    from mac_vendor_lookup import MacLookup
except ImportError:
    MacLookup = None

logger = logging.getLogger("BastionFingerprint")

# Canonical catalog of user-selectable device types (grouped by category for the UI dropdown)
DEVICE_TYPE_CATALOG = [
    # Cameras & Security
    {"id": "ring_camera", "label": "Ring Camera / Doorbell", "category": "Cameras & Security", "short": "Ring"},
    {"id": "wyze_camera", "label": "Wyze / Blink / Arlo Camera", "category": "Cameras & Security", "short": "Camera"},
    {"id": "security_nvr", "label": "Security NVR / DVR", "category": "Cameras & Security", "short": "NVR"},
    # Phones & Tablets
    {"id": "apple_iphone", "label": "Apple iPhone", "category": "Phones & Tablets", "short": "iPhone"},
    {"id": "apple_ipad", "label": "Apple iPad", "category": "Phones & Tablets", "short": "iPad"},
    {"id": "samsung_phone", "label": "Samsung Galaxy Phone / Tablet", "category": "Phones & Tablets", "short": "Galaxy"},
    {"id": "android_device", "label": "Android Phone / Tablet", "category": "Phones & Tablets", "short": "Android"},
    # Computers
    {"id": "apple_mac", "label": "Apple Mac (macOS)", "category": "Computers", "short": "Mac"},
    {"id": "windows_pc", "label": "Windows PC / Laptop", "category": "Computers", "short": "Windows"},
    {"id": "linux_server", "label": "Linux Workstation / Server", "category": "Computers", "short": "Linux"},
    {"id": "raspberry_pi", "label": "Raspberry Pi", "category": "Computers", "short": "Raspberry Pi"},
    # TV & Streaming
    {"id": "apple_tv", "label": "Apple TV", "category": "TV & Streaming", "short": "Apple TV"},
    {"id": "samsung_tv", "label": "Samsung Smart TV", "category": "TV & Streaming", "short": "Samsung TV"},
    {"id": "roku", "label": "Roku Streaming Player / TV", "category": "TV & Streaming", "short": "Roku"},
    {"id": "fire_tv", "label": "Amazon Fire TV", "category": "TV & Streaming", "short": "Fire TV"},
    {"id": "sonos", "label": "Sonos / Smart Speaker", "category": "TV & Streaming", "short": "Sonos"},
    # Smart Home & Network
    {"id": "amazon_echo", "label": "Amazon Echo / Alexa", "category": "Smart Home & Network", "short": "Echo"},
    {"id": "smart_plug_iot", "label": "Smart Plug / IoT (Espressif / Tuya)", "category": "Smart Home & Network", "short": "Smart IoT"},
    {"id": "router_ap", "label": "Router / Mesh Access Point", "category": "Smart Home & Network", "short": "Router/AP"},
    {"id": "gaming_console", "label": "Gaming Console (PlayStation / Xbox / Switch)", "category": "Smart Home & Network", "short": "Console"},
    {"id": "other", "label": "Other / Custom Device", "category": "Smart Home & Network", "short": "Custom"},
]

DEVICE_TYPE_BY_ID = {item["id"]: item for item in DEVICE_TYPE_CATALOG}

# Offline Embedded IEEE OUI Prefix Registry (Normalized 6-hex prefix -> (Vendor Name, Optional Candidate Type))
OFFLINE_OUI_VENDOR_MAP = {
    # Ring LLC
    "187F88": ("Ring LLC", "ring_camera"),
    "343EA4": ("Ring LLC", "ring_camera"),
    "54E019": ("Ring LLC", "ring_camera"),
    "649A63": ("Ring LLC", "ring_camera"),
    "90486C": ("Ring LLC", "ring_camera"),
    "B009DA": ("Ring LLC", "ring_camera"),
    "C4DBAD": ("Ring LLC", "ring_camera"),
    "CCE1D5": ("Ring LLC", "ring_camera"),
    # Raspberry Pi Foundation / Trading
    "B827EB": ("Raspberry Pi Foundation", "raspberry_pi"),
    "DCA632": ("Raspberry Pi Trading Ltd", "raspberry_pi"),
    "E45F01": ("Raspberry Pi Trading Ltd", "raspberry_pi"),
    "28CD4C": ("Raspberry Pi Trading Ltd", "raspberry_pi"),
    "D83ADD": ("Raspberry Pi Trading Ltd", "raspberry_pi"),
    "2CF05D": ("Raspberry Pi Trading Ltd", "raspberry_pi"),
    # Roku, Inc.
    "000D4B": ("Roku, Inc.", "roku"),
    "080581": ("Roku, Inc.", "roku"),
    "20EFBD": ("Roku, Inc.", "roku"),
    "84EAED": ("Roku, Inc.", "roku"),
    "AC3A7A": ("Roku, Inc.", "roku"),
    "B0A737": ("Roku, Inc.", "roku"),
    "B83E59": ("Roku, Inc.", "roku"),
    "C83A6B": ("Roku, Inc.", "roku"),
    "D04D2C": ("Roku, Inc.", "roku"),
    "D83134": ("Roku, Inc.", "roku"),
    # Sonos, Inc.
    "000E58": ("Sonos, Inc.", "sonos"),
    "347E5C": ("Sonos, Inc.", "sonos"),
    "48A6B8": ("Sonos, Inc.", "sonos"),
    "5CAAFD": ("Sonos, Inc.", "sonos"),
    "7828CA": ("Sonos, Inc.", "sonos"),
    "949F3E": ("Sonos, Inc.", "sonos"),
    "B8E937": ("Sonos, Inc.", "sonos"),
    "F0F6C1": ("Sonos, Inc.", "sonos"),
    # Espressif Inc. (Smart Plugs / ESP8266 / ESP32 IoT)
    "18FE34": ("Espressif Inc.", "smart_plug_iot"),
    "240AC4": ("Espressif Inc.", "smart_plug_iot"),
    "2462AB": ("Espressif Inc.", "smart_plug_iot"),
    "2C3AE8": ("Espressif Inc.", "smart_plug_iot"),
    "30AEA4": ("Espressif Inc.", "smart_plug_iot"),
    "3C71BF": ("Espressif Inc.", "smart_plug_iot"),
    "40F520": ("Espressif Inc.", "smart_plug_iot"),
    "483FDA": ("Espressif Inc.", "smart_plug_iot"),
    "5CCF7F": ("Espressif Inc.", "smart_plug_iot"),
    "600194": ("Espressif Inc.", "smart_plug_iot"),
    "68C63A": ("Espressif Inc.", "smart_plug_iot"),
    "807D3A": ("Espressif Inc.", "smart_plug_iot"),
    "840D8E": ("Espressif Inc.", "smart_plug_iot"),
    "84CCA8": ("Espressif Inc.", "smart_plug_iot"),
    "84F3EB": ("Espressif Inc.", "smart_plug_iot"),
    "A020A6": ("Espressif Inc.", "smart_plug_iot"),
    "A4CF12": ("Espressif Inc.", "smart_plug_iot"),
    "B4E62D": ("Espressif Inc.", "smart_plug_iot"),
    "BCDDC2": ("Espressif Inc.", "smart_plug_iot"),
    "C44F33": ("Espressif Inc.", "smart_plug_iot"),
    "CC50E3": ("Espressif Inc.", "smart_plug_iot"),
    "DC4F22": ("Espressif Inc.", "smart_plug_iot"),
    "ECFAB0": ("Espressif Inc.", "smart_plug_iot"),
    # Amazon Technologies Inc.
    "00FC8B": ("Amazon Technologies Inc.", "amazon_echo"),
    "0C47C9": ("Amazon Technologies Inc.", "amazon_echo"),
    "18742E": ("Amazon Technologies Inc.", "amazon_echo"),
    "34D270": ("Amazon Technologies Inc.", "amazon_echo"),
    "38F73D": ("Amazon Technologies Inc.", "amazon_echo"),
    "40B4CD": ("Amazon Technologies Inc.", "amazon_echo"),
    "44650D": ("Amazon Technologies Inc.", "amazon_echo"),
    "50DCE7": ("Amazon Technologies Inc.", "amazon_echo"),
    "6837E9": ("Amazon Technologies Inc.", "amazon_echo"),
    "6854FD": ("Amazon Technologies Inc.", "amazon_echo"),
    "74C246": ("Amazon Technologies Inc.", "amazon_echo"),
    "84D6D0": ("Amazon Technologies Inc.", "amazon_echo"),
    "A002DC": ("Amazon Technologies Inc.", "amazon_echo"),
    "AC63BE": ("Amazon Technologies Inc.", "amazon_echo"),
    "B47C9C": ("Amazon Technologies Inc.", "amazon_echo"),
    "F0272D": ("Amazon Technologies Inc.", "amazon_echo"),
    "FC65DE": ("Amazon Technologies Inc.", "amazon_echo"),
    # Apple, Inc.
    "001CB3": ("Apple, Inc.", "apple_mac"),
    "002500": ("Apple, Inc.", "apple_mac"),
    "147DDA": ("Apple, Inc.", "apple_mac"),
    "186590": ("Apple, Inc.", "apple_mac"),
    "28CFE9": ("Apple, Inc.", "apple_mac"),
    "3C0630": ("Apple, Inc.", "apple_mac"),
    "3C22FB": ("Apple, Inc.", "apple_mac"),
    "406C8F": ("Apple, Inc.", "apple_mac"),
    "50ED3C": ("Apple, Inc.", "apple_mac"),
    "600308": ("Apple, Inc.", "apple_mac"),
    "64B0A6": ("Apple, Inc.", "apple_mac"),
    "705681": ("Apple, Inc.", "apple_mac"),
    "784F43": ("Apple, Inc.", "apple_mac"),
    "88665A": ("Apple, Inc.", "apple_mac"),
    "8C8590": ("Apple, Inc.", "apple_mac"),
    "9801A7": ("Apple, Inc.", "apple_mac"),
    "A483E7": ("Apple, Inc.", "apple_mac"),
    "ACBC32": ("Apple, Inc.", "apple_mac"),
    "B8E856": ("Apple, Inc.", "apple_mac"),
    "BC52B7": ("Apple, Inc.", "apple_mac"),
    "C869CD": ("Apple, Inc.", "apple_mac"),
    "D0817A": ("Apple, Inc.", "apple_mac"),
    "DC2B2A": ("Apple, Inc.", "apple_mac"),
    "F01898": ("Apple, Inc.", "apple_mac"),
    "F8FFC2": ("Apple, Inc.", "apple_mac"),
    # Samsung Electronics Co., Ltd
    "001632": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "08D42B": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "1449E0": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "28395E": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "380195": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "4844F7": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "508569": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "5C497D": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "64B310": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "78BD6D": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "8425DB": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "8C79F5": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "90F1AA": ("Samsung Electronics Co., Ltd", "samsung_phone"),
    "A823FE": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "BC1485": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "C09727": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "D0667B": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    "E47CF9": ("Samsung Electronics Co., Ltd", "samsung_tv"),
    # Wyze Labs / Blink / Arlo
    "2CAA8E": ("Wyze Labs Inc.", "wyze_camera"),
    "7C78B2": ("Wyze Labs Inc.", "wyze_camera"),
    "D03F27": ("Wyze Labs Inc.", "wyze_camera"),
    # Sony / Nintendo / Microsoft Gaming
    "001FA7": ("Sony Interactive Entertainment", "gaming_console"),
    "709E29": ("Sony Interactive Entertainment", "gaming_console"),
    "98B6E9": ("Nintendo Co., Ltd", "gaming_console"),
    "582F40": ("Nintendo Co., Ltd", "gaming_console"),
    # Ubiquiti / Netgear / TP-Link / Cisco
    "24A43C": ("Ubiquiti Inc.", "router_ap"),
    "7483C2": ("Ubiquiti Inc.", "router_ap"),
    "802AA8": ("Ubiquiti Inc.", "router_ap"),
    "F09FC2": ("Ubiquiti Inc.", "router_ap"),
    "50C7BF": ("TP-Link Systems Inc.", "router_ap"),
    "B0BE76": ("TP-Link Systems Inc.", "router_ap"),
}

# Passive DNS Behavioral Signature Rules
DNS_BEHAVIORAL_SIGNATURES = [
    # 1. Ring Camera / Doorbell
    {
        "type": "ring_camera",
        "label": "Ring Camera / Doorbell",
        "base_confidence": 94,
        "suffixes": (
            "ring.com",
            "fw.ring.com",
            "ring-edge.com",
            "prd-kinesis-stats.us-east-1.amazonaws.com",
            "ring-devices.com",
        ),
    },
    # 2. Wyze / Blink / Arlo Camera
    {
        "type": "wyze_camera",
        "label": "Wyze / Blink / Arlo Camera",
        "base_confidence": 92,
        "suffixes": (
            "wyzecam.com",
            "wyze.com",
            "immedia-semi.com",
            "blinkforhome.com",
            "arlo.com",
            "arlocloud.com",
        ),
    },
    # 3. Apple Mac (macOS)
    {
        "type": "apple_mac",
        "label": "Apple Mac (macOS)",
        "base_confidence": 90,
        "suffixes": (
            "swscan.apple.com",
            "mesu.apple.com",
            "gdmf.apple.com",
            "osxapps.itunes.apple.com",
            "mac-services.apple.com",
        ),
    },
    # 4. Apple iPhone / iPad (iOS)
    {
        "type": "apple_iphone",
        "label": "Apple iPhone / iPad (iOS)",
        "base_confidence": 88,
        "suffixes": (
            "guzzoni.apple.com",
            "mask.icloud.com",
            "mask-h2.icloud.com",
            "push.apple.com",
            "gspe1-ssl.ls.apple.com",
            "iphonesubmissions.apple.com",
        ),
    },
    # 5. Samsung Phone / Tablet
    {
        "type": "samsung_phone",
        "label": "Samsung Galaxy Phone / Tablet",
        "base_confidence": 89,
        "suffixes": (
            "samsungcloudsolution.com",
            "ospserver.net",
            "diagmon-serviceapi.samsungdm.com",
            "samsungapps.com",
            "gld.push.samsungosp.com",
        ),
    },
    # 6. Samsung Smart TV
    {
        "type": "samsung_tv",
        "label": "Samsung Smart TV",
        "base_confidence": 95,
        "suffixes": (
            "lcprd1.samsungcloudsolution.net",
            "samsungotn.net",
            "samsungacr.com",
            "samsungadhub.com",
            "samsungads.com",
            "gpm.samsungqbe.com",
        ),
    },
    # 7. Amazon Echo / Fire TV
    {
        "type": "amazon_echo",
        "label": "Amazon Echo / Fire TV",
        "base_confidence": 91,
        "suffixes": (
            "device-metrics-us.amazon.com",
            "device-metrics-us-2.amazon.com",
            "dcape-na.amazon.com",
            "pindorama.amazon.com",
            "bob-dispatch-prod-na.amazon.com",
            "aviary.amazon.com",
        ),
        "regex": re.compile(r"^avs-alexa-[a-z0-9-]+\.amazon\.com$", re.I),
    },
    # 8. Roku
    {
        "type": "roku",
        "label": "Roku Streaming Player / TV",
        "base_confidence": 96,
        "suffixes": (
            "scribe.logs.roku.com",
            "cooper.logs.roku.com",
            "liberty.logs.roku.com",
            "api.roku.com",
            "p.ads.roku.com",
            "ravm.tv",
            "rokutime.com",
        ),
    },
    # 9. Windows PC
    {
        "type": "windows_pc",
        "label": "Windows PC / Laptop",
        "base_confidence": 91,
        "suffixes": (
            "msftconnecttest.com",
            "msftncsi.com",
            "settings-win.data.microsoft.com",
            "v10.events.data.microsoft.com",
            "v20.events.data.microsoft.com",
            "windowsupdate.microsoft.com",
            "slscr.update.microsoft.com",
        ),
    },
    # 10. Sonos
    {
        "type": "sonos",
        "label": "Sonos / Smart Speaker",
        "base_confidence": 95,
        "suffixes": (
            "sonos.com",
            "update-firmware.sonos.com",
            "msmetrics.ws.sonos.com",
        ),
    },
    # 11. Smart Plug / IoT (Tuya / Espressif)
    {
        "type": "smart_plug_iot",
        "label": "Smart Plug / IoT Device",
        "base_confidence": 92,
        "suffixes": (
            "tuyaus.com",
            "tuyaeu.com",
            "tuyacn.com",
            "iot-dns.com",
            "p2p-tuya.com",
            "espressif.com",
        ),
    },
    # 12. Gaming Console
    {
        "type": "gaming_console",
        "label": "Gaming Console",
        "base_confidence": 90,
        "suffixes": (
            "playstation.net",
            "np.playstation.net",
            "xboxlive.com",
            "nintendo.net",
            "lp1.d4c.nintendo.net",
        ),
    },
]

_LOCALLY_ADMINISTERED_HEX = {"2", "6", "A", "E"}


def ensure_client_profiles_schema(sconn):
    """
    Ensures `client_profiles` exists inside `shield.db` to store user-confirmed
    device types, custom device labels, ARP/MAC vendor info, and passive DNS clues.
    """
    sconn.row_factory = sqlite3.Row
    sconn.execute("""
        CREATE TABLE IF NOT EXISTS client_profiles (
            client_key TEXT PRIMARY KEY,
            client_ip TEXT DEFAULT '',
            selected_device_type TEXT DEFAULT NULL,
            custom_device_label TEXT DEFAULT NULL,
            detected_mac TEXT DEFAULT NULL,
            mac_vendor TEXT DEFAULT NULL,
            dns_suggestions TEXT DEFAULT '[]',
            updated_at REAL NOT NULL DEFAULT 0
        )
    """)
    sconn.execute("CREATE INDEX IF NOT EXISTS idx_client_profiles_ip ON client_profiles(client_ip)")


def is_randomized_private_mac(mac_str):
    """
    Checks the IEEE locally administered bit (bit 1 of the first octet).
    If the second hexadecimal character of the MAC address is 2, 6, A, or E,
    the MAC address is a locally administered / randomized private MAC.
    """
    if not mac_str or str(mac_str).startswith("ip:"):
        return False
    clean = re.sub(r"[^0-9A-Fa-f]", "", str(mac_str)).upper()
    if len(clean) < 12:
        return False
    return clean[1] in _LOCALLY_ADMINISTERED_HEX


class DeviceFingerprintManager:
    """
    Passive, non-blocking Device Fingerprinting & User-Confirmed Device Type Manager.
    NEVER auto-assigns `selected_device_type`; only collects passive MAC/OUI/DNS clues
    and persists explicit user selections to `shield.db`.
    """
    def __init__(self, shield_db_path="data/shield.db", cache_db_path="data/cache.db", client_manager=None):
        self.shield_db_path = os.path.abspath(shield_db_path)
        self.cache_db_path = os.path.abspath(cache_db_path)
        self.client_manager = client_manager

        self._lock = threading.RLock()
        self._profiles_by_key = {}
        self._profiles_by_ip = {}
        self._live_dns_matches = {}
        self._arp_cache = {}
        self._arp_cache_ts = 0.0

        self._mac_lookup_lib = None
        if MacLookup is not None:
            try:
                self._mac_lookup_lib = MacLookup()
            except Exception:
                self._mac_lookup_lib = None

        self._init_and_load()

    def _get_shield_conn(self):
        os.makedirs(os.path.dirname(self.shield_db_path), exist_ok=True)
        conn = sqlite3.connect(self.shield_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _get_cache_conn(self):
        os.makedirs(os.path.dirname(self.cache_db_path), exist_ok=True)
        conn = sqlite3.connect(self.cache_db_path, timeout=30.0)
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=NORMAL;")
        conn.execute("PRAGMA busy_timeout=30000;")
        return conn

    def _init_and_load(self):
        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_client_profiles_schema(sconn)
                    rows = sconn.execute(
                        "SELECT client_key, client_ip, selected_device_type, custom_device_label, "
                        "detected_mac, mac_vendor, dns_suggestions, updated_at FROM client_profiles"
                    ).fetchall()
                    with self._lock:
                        for r in rows:
                            d = dict(r)
                            ck = str(d.get("client_key") or "").strip().lower()
                            cip = normalize_ip(d.get("client_ip") or "")
                            try:
                                d["dns_suggestions"] = json.loads(d.get("dns_suggestions") or "[]")
                            except Exception:
                                d["dns_suggestions"] = []
                            if ck:
                                self._profiles_by_key[ck] = d
                            if cip:
                                self._profiles_by_ip[cip] = d
        except Exception as e:
            logger.error("Failed loading client_profiles from shield.db: %s", e)

    def lookup_mac_vendor(self, mac_str):
        """
        Resolves the hardware manufacturer for a MAC address or returns
        `"Randomized Private MAC — Likely Mobile/Laptop"` when the locally administered bit is set.
        """
        if not mac_str or str(mac_str).startswith("ip:"):
            return None, False, None

        clean_hex = re.sub(r"[^0-9A-Fa-f]", "", str(mac_str)).upper()
        if len(clean_hex) < 6:
            return None, False, None

        if is_randomized_private_mac(clean_hex):
            return "Randomized Private MAC — Likely Mobile/Laptop", True, None

        oui6 = clean_hex[:6]
        if oui6 in OFFLINE_OUI_VENDOR_MAP:
            v_name, cand_type = OFFLINE_OUI_VENDOR_MAP[oui6]
            return v_name, False, cand_type

        if self._mac_lookup_lib is not None:
            try:
                v_name = self._mac_lookup_lib.lookup(str(mac_str))
                if v_name:
                    return str(v_name).strip(), False, self._infer_type_from_vendor_name(v_name)
            except Exception:
                pass

        return "Standard IEEE MAC (Vendor Unlisted)", False, None

    @staticmethod
    def _infer_type_from_vendor_name(vendor_name):
        v_low = (vendor_name or "").lower()
        if "ring" in v_low:
            return "ring_camera"
        if "raspberry" in v_low:
            return "raspberry_pi"
        if "roku" in v_low:
            return "roku"
        if "sonos" in v_low:
            return "sonos"
        if "espressif" in v_low or "tuya" in v_low:
            return "smart_plug_iot"
        if "amazon" in v_low:
            return "amazon_echo"
        if "wyze" in v_low or "arlo" in v_low:
            return "wyze_camera"
        if "apple" in v_low:
            return "apple_mac"
        if "samsung" in v_low:
            return "samsung_phone"
        if "nintendo" in v_low or "sony" in v_low:
            return "gaming_console"
        if "ubiquiti" in v_low or "netgear" in v_low or "tp-link" in v_low:
            return "router_ap"
        return None

    def _read_arp_table_fast(self):
        now = time.time()
        with self._lock:
            if (now - self._arp_cache_ts) < 10.0 and self._arp_cache:
                return dict(self._arp_cache)

        arp_map = {}
        if os.path.exists("/proc/net/arp"):
            try:
                with open("/proc/net/arp", "r", encoding="utf-8") as f:
                    for line in f.readlines()[1:]:
                        parts = line.split()
                        if len(parts) >= 4:
                            ip_s = normalize_ip(parts[0])
                            mac_s = parts[3].strip().upper()
                            if ip_s and mac_s and mac_s != "00:00:00:00:00:00" and ":" in mac_s:
                                arp_map[ip_s] = mac_s
            except Exception:
                pass

        try:
            out = subprocess.check_output(
                ["ip", "neigh", "show"], stderr=subprocess.DEVNULL, timeout=1.2
            ).decode("utf-8", errors="ignore")
            for line in out.splitlines():
                parts = line.split()
                if "lladdr" in parts:
                    idx = parts.index("lladdr")
                    if idx > 0 and idx + 1 < len(parts):
                        ip_s = normalize_ip(parts[0])
                        mac_s = parts[idx + 1].strip().upper()
                        if ip_s and mac_s and ":" in mac_s and mac_s != "00:00:00:00:00:00":
                            arp_map[ip_s] = mac_s
        except Exception:
            pass

        with self._lock:
            self._arp_cache = arp_map
            self._arp_cache_ts = now
        return arp_map

    @staticmethod
    def match_domain_against_signatures(domain):
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            return []
        hits = []
        for sig in DNS_BEHAVIORAL_SIGNATURES:
            matched = False
            for suf in sig.get("suffixes", ()):
                if clean == suf or clean.endswith("." + suf):
                    matched = True
                    break
            if not matched and sig.get("regex") is not None:
                if sig["regex"].match(clean):
                    matched = True
            if matched:
                hits.append(sig)
        return hits

    def observe_query(self, client_ip, domain):
        """
        O(1) non-blocking hook called during query logging to record passive DNS
        behavioral clues in memory without touching SQLite on the DNS hot path.
        """
        norm_ip = normalize_ip(client_ip)
        if not norm_ip or not domain:
            return
        hits = self.match_domain_against_signatures(domain)
        if not hits:
            return
        clean_dom = domain.lower().strip().rstrip(".")
        with self._lock:
            bucket = self._live_dns_matches.get(norm_ip)
            if bucket is None:
                bucket = {}
                self._live_dns_matches[norm_ip] = bucket
            for sig in hits:
                dtype = sig["type"]
                mset = bucket.get(dtype)
                if mset is None:
                    mset = set()
                    bucket[dtype] = mset
                if len(mset) < 8:
                    mset.add(clean_dom)

    def _collect_dns_suggestions_for_ips(self, ip_set, detected_mac=None, mac_vendor=None, vendor_cand_type=None, hostname=""):
        type_domains = {}

        with self._lock:
            for ip in ip_set:
                b = self._live_dns_matches.get(ip)
                if b:
                    for dtype, dset in b.items():
                        type_domains.setdefault(dtype, set()).update(dset)

        if ip_set:
            try:
                placeholders = ",".join("?" for _ in ip_set)
                params = tuple(sorted(ip_set))
                with closing(self._get_cache_conn()) as cconn:
                    rows = cconn.execute(
                        f"SELECT DISTINCT domain FROM query_history WHERE LOWER(client_ip) IN ({placeholders}) "
                        f"ORDER BY id DESC LIMIT 400",
                        params,
                    ).fetchall()
                for r in rows:
                    dom = r["domain"]
                    for sig in self.match_domain_against_signatures(dom):
                        s_set = type_domains.setdefault(sig["type"], set())
                        if len(s_set) < 6:
                            s_set.add(str(dom).lower().strip())
            except Exception as e:
                logger.debug("Query history signature scan skipped: %s", e)

        suggestions = []
        seen_types = set()

        for sig in DNS_BEHAVIORAL_SIGNATURES:
            dtype = sig["type"]
            matched_doms = sorted(type_domains.get(dtype) or [])
            if not matched_doms:
                continue
            seen_types.add(dtype)
            conf = min(99, int(sig["base_confidence"]) + max(0, len(matched_doms) - 1) * 2)
            if vendor_cand_type == dtype:
                conf = min(99, conf + 3)
            sample_str = " & ".join(matched_doms[:3])
            suggestions.append({
                "type": dtype,
                "label": sig["label"],
                "confidence": conf,
                "source": "dns_pattern",
                "matched_domains": matched_doms[:4],
                "reason": f"Matched {sample_str}",
            })

        if vendor_cand_type and vendor_cand_type in DEVICE_TYPE_BY_ID and vendor_cand_type not in seen_types:
            t_meta = DEVICE_TYPE_BY_ID[vendor_cand_type]
            seen_types.add(vendor_cand_type)
            suggestions.append({
                "type": vendor_cand_type,
                "label": t_meta["label"],
                "confidence": 85,
                "source": "mac_oui",
                "matched_domains": [],
                "reason": f"MAC OUI Vendor: {mac_vendor}",
            })

        h_low = (hostname or "").lower()
        if h_low:
            host_rules = [
                ("iphone", "apple_iphone", 92),
                ("ipad", "apple_ipad", 92),
                ("macbook", "apple_mac", 92),
                ("imac", "apple_mac", 92),
                ("mac-mini", "apple_mac", 92),
                ("apple-tv", "apple_tv", 92),
                ("appletv", "apple_tv", 92),
                ("roku", "roku", 92),
                ("ring", "ring_camera", 92),
                ("galaxy", "samsung_phone", 90),
                ("raspberrypi", "raspberry_pi", 94),
                ("sonos", "sonos", 92),
                ("desktop-", "windows_pc", 86),
                ("laptop-", "windows_pc", 86),
            ]
            for token, dtype, h_conf in host_rules:
                if token in h_low and dtype not in seen_types and dtype in DEVICE_TYPE_BY_ID:
                    seen_types.add(dtype)
                    suggestions.append({
                        "type": dtype,
                        "label": DEVICE_TYPE_BY_ID[dtype]["label"],
                        "confidence": h_conf,
                        "source": "hostname",
                        "matched_domains": [],
                        "reason": f"Hostname pattern ({hostname})",
                    })

        suggestions.sort(key=lambda x: (-int(x.get("confidence") or 0), x.get("label") or ""))
        return suggestions[:5]

    def _resolve_client_context(self, identifier):
        ident = (identifier or "").strip()
        norm_ip = normalize_ip(ident)
        ips = {norm_ip} if (norm_ip and ("." in norm_ip or ":" in norm_ip)) else set()
        detected_mac = ""
        hostname = ""
        disp_name = ident

        if self.client_manager is not None:
            try:
                all_c = self.client_manager.get_all_clients(active_window_sec=86400.0)
                for c in all_c:
                    c_ips = [normalize_ip(x) for x in (c.get("ips") or [])]
                    if (
                        c.get("mac_address") == ident
                        or c.get("last_ip") == norm_ip
                        or norm_ip in c_ips
                        or (c.get("canonical_key") or "").lower() == ident.lower()
                    ):
                        for x in c_ips:
                            if x:
                                ips.add(x)
                        if c.get("last_ip"):
                            norm_ip = normalize_ip(c["last_ip"])
                            ips.add(norm_ip)
                        raw_m = c.get("mac_address") or ""
                        if raw_m and not raw_m.startswith("ip:"):
                            detected_mac = raw_m.upper()
                        hostname = c.get("auto_hostname") or ""
                        disp_name = c.get("display_name") or norm_ip or ident
                        break
            except Exception:
                pass

        if not detected_mac:
            arp_map = self._read_arp_table_fast()
            for cand_ip in list(ips):
                if cand_ip in arp_map:
                    detected_mac = arp_map[cand_ip]
                    break

        ckey = canonical_client_key(disp_name, norm_ip or ident)
        return ckey, norm_ip, ips, detected_mac, hostname, disp_name

    def get_Saved_profile_fast(self, client_obj_or_ip):
        """
        O(1) in-memory lookup returning the user-confirmed profile dict (or `None`)
        for enriching `/api/clients` and `/api/stats` without any disk I/O.
        """
        with self._lock:
            if isinstance(client_obj_or_ip, dict):
                ck = str(client_obj_or_ip.get("canonical_key") or "").strip().lower()
                if ck and ck in self._profiles_by_key:
                    return self._profiles_by_key[ck]
                lip = normalize_ip(client_obj_or_ip.get("last_ip") or "")
                if lip and lip in self._profiles_by_ip:
                    return self._profiles_by_ip[lip]
                for x in (client_obj_or_ip.get("ips") or []):
                    nx = normalize_ip(x)
                    if nx and nx in self._profiles_by_ip:
                        return self._profiles_by_ip[nx]
                return None

            s = str(client_obj_or_ip or "").strip()
            nip = normalize_ip(s)
            return self._profiles_by_ip.get(nip) or self._profiles_by_key.get(s.lower())

    def purge_client_profiles(self, client_keys, client_ips):
        """Forget saved device labels/types for purged client identities."""
        keys = {str(k).strip().lower() for k in (client_keys or []) if str(k).strip()}
        ips = {normalize_ip(ip) for ip in (client_ips or []) if normalize_ip(ip)}
        if not keys and not ips:
            return 0
        clauses, params = [], []
        if keys:
            marks = ",".join("?" for _ in keys)
            clauses.extend((f"LOWER(client_key) IN ({marks})", f"LOWER(COALESCE(detected_mac, '')) IN ({marks})"))
            params.extend(sorted(keys))
            params.extend(sorted(keys))
        if ips:
            marks = ",".join("?" for _ in ips)
            clauses.append(f"client_ip IN ({marks})")
            params.extend(sorted(ips))
        with closing(self._get_shield_conn()) as sconn:
            with sconn:
                ensure_client_profiles_schema(sconn)
                deleted = sconn.execute(
                    f"DELETE FROM client_profiles WHERE {' OR '.join(clauses)}", tuple(params)
                ).rowcount
                rows = sconn.execute(
                    "SELECT client_key, client_ip, selected_device_type, custom_device_label, "
                    "detected_mac, mac_vendor, dns_suggestions, updated_at FROM client_profiles"
                ).fetchall()
        with self._lock:
            self._profiles_by_key.clear()
            self._profiles_by_ip.clear()
            for row in rows:
                record = dict(row)
                try:
                    record["dns_suggestions"] = json.loads(record.get("dns_suggestions") or "[]")
                except Exception:
                    record["dns_suggestions"] = []
                key = str(record.get("client_key") or "").strip().lower()
                ip = normalize_ip(record.get("client_ip") or "")
                if key:
                    self._profiles_by_key[key] = record
                if ip:
                    self._profiles_by_ip[ip] = record
        return max(0, int(deleted or 0))

    # Lowercase alias so both `get_Saved_profile_fast` and `get_saved_profile_fast` work
    get_saved_profile_fast = get_Saved_profile_fast

    def enrich_client_dict(self, c):
        """
        Attaches user-confirmed `selected_device_type`, `device_type_label`,
        `device_type_short`, and `custom_device_label` to a client dictionary.
        """
        if not isinstance(c, dict):
            return c
        prof = self.get_Saved_profile_fast(c)
        sel_type = (prof.get("selected_device_type") if prof else None) or None
        cust_lbl = (prof.get("custom_device_label") if prof else None) or ""
        t_meta = DEVICE_TYPE_BY_ID.get(sel_type) if sel_type else None

        c["selected_device_type"] = sel_type
        c["custom_device_label"] = cust_lbl
        if sel_type:
            c["device_type_label"] = cust_lbl or (t_meta["label"] if t_meta else sel_type)
            c["device_type_short"] = cust_lbl or (t_meta["short"] if t_meta else sel_type)
            c["device_type_category"] = t_meta["category"] if t_meta else "Custom"
        else:
            c["device_type_label"] = ""
            c["device_type_short"] = ""
            c["device_type_category"] = ""
        return c

    def get_client_fingerprint(self, identifier):
        """
        Serves `GET /api/clients/{client_id}/fingerprint`.
        """
        ckey, primary_ip, ip_set, detected_mac, hostname, disp_name = self._resolve_client_context(identifier)
        saved = self.get_Saved_profile_fast({"canonical_key": ckey, "last_ip": primary_ip, "ips": list(ip_set)})

        if not detected_mac and saved and saved.get("detected_mac"):
            detected_mac = saved["detected_mac"]

        mac_vendor, is_random_mac, vendor_cand_type = self.lookup_mac_vendor(detected_mac)
        suggestions = self._collect_dns_suggestions_for_ips(
            ip_set=ip_set,
            detected_mac=detected_mac,
            mac_vendor=mac_vendor,
            vendor_cand_type=vendor_cand_type,
            hostname=hostname,
        )

        selected_type = (saved.get("selected_device_type") if saved else None) or None
        custom_label = (saved.get("custom_device_label") if saved else None) or ""
        t_meta = DEVICE_TYPE_BY_ID.get(selected_type) if selected_type else None

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_client_profiles_schema(sconn)
                    now = time.time()
                    sconn.execute(
                        """
                        INSERT INTO client_profiles
                        (client_key, client_ip, selected_device_type, custom_device_label, detected_mac, mac_vendor, dns_suggestions, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(client_key) DO UPDATE SET
                            client_ip = excluded.client_ip,
                            detected_mac = COALESCE(NULLIF(excluded.detected_mac, ''), client_profiles.detected_mac),
                            mac_vendor = COALESCE(NULLIF(excluded.mac_vendor, ''), client_profiles.mac_vendor),
                            dns_suggestions = excluded.dns_suggestions,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ckey,
                            primary_ip or "",
                            selected_type,
                            custom_label or None,
                            detected_mac or None,
                            mac_vendor or None,
                            json.dumps(suggestions),
                            now,
                        ),
                    )
        except Exception as e:
            logger.debug("Non-fatal passive clue update skipped: %s", e)

        return {
            "client_key": ckey,
            "client_ip": primary_ip,
            "ips": sorted(ip_set),
            "display_name": disp_name,
            "hostname": hostname or "",
            "detected_mac": detected_mac or "",
            "mac_vendor": mac_vendor or ("Unavailable / Routed Subnet" if not detected_mac else "Unknown Vendor"),
            "is_randomized_mac": bool(is_random_mac),
            "selected_device_type": selected_type,
            "selected_device_type_label": (custom_label or (t_meta["label"] if t_meta else "")) if selected_type else "",
            "custom_device_label": custom_label,
            "suggestions": suggestions,
            "catalog": DEVICE_TYPE_CATALOG,
        }

    def save_user_device_type(self, identifier, selected_device_type=None, custom_device_label=None):
        """
        Persists the user's explicit device type choice into `client_profiles` inside `shield.db`.
        """
        ckey, primary_ip, ip_set, detected_mac, hostname, disp_name = self._resolve_client_context(identifier)
        if not ckey and not primary_ip:
            return False, "Invalid client identifier"

        raw_type = (selected_device_type or "").strip().lower()
        if raw_type in ("", "none", "null", "unassigned", "clear"):
            clean_type = None
        else:
            if raw_type not in DEVICE_TYPE_BY_ID:
                return False, f"Unknown device type '{raw_type}'"
            clean_type = raw_type

        clean_custom = (custom_device_label or "").strip()[:48] or None
        if clean_type is None:
            clean_custom = None

        mac_vendor, _, vendor_cand_type = self.lookup_mac_vendor(detected_mac)
        suggestions = self._collect_dns_suggestions_for_ips(
            ip_set=ip_set,
            detected_mac=detected_mac,
            mac_vendor=mac_vendor,
            vendor_cand_type=vendor_cand_type,
            hostname=hostname,
        )
        now = time.time()

        record = {
            "client_key": ckey,
            "client_ip": primary_ip or "",
            "selected_device_type": clean_type,
            "custom_device_label": clean_custom,
            "detected_mac": detected_mac or None,
            "mac_vendor": mac_vendor or None,
            "dns_suggestions": suggestions,
            "updated_at": now,
        }

        try:
            with closing(self._get_shield_conn()) as sconn:
                with sconn:
                    ensure_client_profiles_schema(sconn)
                    sconn.execute(
                        """
                        INSERT INTO client_profiles
                        (client_key, client_ip, selected_device_type, custom_device_label, detected_mac, mac_vendor, dns_suggestions, updated_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                        ON CONFLICT(client_key) DO UPDATE SET
                            client_ip = excluded.client_ip,
                            selected_device_type = excluded.selected_device_type,
                            custom_device_label = excluded.custom_device_label,
                            detected_mac = COALESCE(excluded.detected_mac, client_profiles.detected_mac),
                            mac_vendor = COALESCE(excluded.mac_vendor, client_profiles.mac_vendor),
                            dns_suggestions = excluded.dns_suggestions,
                            updated_at = excluded.updated_at
                        """,
                        (
                            ckey,
                            primary_ip or "",
                            clean_type,
                            clean_custom,
                            detected_mac or None,
                            mac_vendor or None,
                            json.dumps(suggestions),
                            now,
                        ),
                    )
        except Exception as e:
            logger.error("Failed saving user device type for %s: %s", ckey, e)
            return False, f"Database error: {e}"

        with self._lock:
            self._profiles_by_key[ckey] = record
            if primary_ip:
                self._profiles_by_ip[primary_ip] = record
            for ip in ip_set:
                if ip:
                    self._profiles_by_ip[ip] = record

        return True, self.get_client_fingerprint(identifier)
