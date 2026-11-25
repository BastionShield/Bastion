import ipaddress
import logging
import re
import threading
import time
from core.clients import normalize_ip

logger = logging.getLogger("BastionSubnetPolicy")

# Aggressive IoT, smart-TV, and OS telemetry patterns blocked when `block_telemetry` or `strict_block` is active
IOT_TELEMETRY_EXACT_AND_SUFFIXES = (
    "metrics.icloud.com",
    "xp.apple.com",
    "iphonesubmissions.apple.com",
    "radarsubmissions.apple.com",
    "vortex.data.microsoft.com",
    "settings-win.data.microsoft.com",
    "watson.telemetry.microsoft.com",
    "oca.telemetry.microsoft.com",
    "sqm.telemetry.microsoft.com",
    "telecommand.telemetry.microsoft.com",
    "df.telemetry.microsoft.com",
    "reports.wes.df.telemetry.microsoft.com",
    "services.wes.df.telemetry.microsoft.com",
    "sqm.df.telemetry.microsoft.com",
    "telemetry.microsoft.com",
    "telemetry.urs.microsoft.com",
    "Client-Telemetry.googleapis.com".lower(),
    "firebaselogging.googleapis.com",
    "firebaselogging-pa.googleapis.com",
    "app-measurement.com",
    "crashlytics.com",
    "flurry.com",
    "data.flurry.com",
    "device-metrics-us.amazon.com",
    "device-metrics-us-2.amazon.com",
    "mas-ext.amazon.com",
    "unagi.amazon.com",
    "unagi-na.amazon.com",
    "fls-na.amazon.com",
    "scribe.logs.roku.com",
    "cooper.logs.roku.com",
    "liberty.logs.roku.com",
    "track.sr.roku.com",
    "amoeba.roku.com",
    "giga.logs.roku.com",
    "ravm.tv",
    "samsungacr.com",
    "samsungadhub.com",
    "samsungads.com",
    "samsungelectronics.com",
    "gpm.samsungqbe.com",
    "log-config.samsungacr.com",
    "lgad.cjpowercast.com",
    "ad.lgappstv.com",
    "smartclip.net",
    "smartclip.com",
    "ibs.lgappstv.com",
    "yumenetworks.com",
    "hbbtv.prosieben.de",
    "inscape.tv",
    "tvinteractive.tv",
    "cognitive.networks",
    "amba.tv",
    "alphonso.tv",
    "acrcloud.com",
    "tuyaus.com",
    "tuyaeu.com",
    "tuyacn.com",
    "iot-dns.com",
    "p2p-tuya.com",
    "log.aliyuncs.com",
    "ad.xiaomi.com",
    "data.mistat.xiaomi.com",
    "tracking.miui.com",
    "sdkconfig.ad.xiaomi.com",
    "api.ad.xiaomi.com",
)

IOT_TELEMETRY_SET = frozenset(IOT_TELEMETRY_EXACT_AND_SUFFIXES)

_TELEMETRY_LABEL_RE = re.compile(
    r"(?:^|[.-])(telemetry|metrics|beacon|analytics|crashlytics|adservice|adserver|adsdk|pixel|logcollect|statcollect|acrcloud)(?:$|[.-])",
    re.I,
)


class SubnetPolicyEngine:
    """
    O(1) cached in-memory longest-prefix CIDR lookup engine for Phase 7 Multi-VLAN / Subnet Policy Mapping.
    Supports IPv4 and IPv6 subnets sorted by most specific prefix length first (e.g. /28 before /24).
    """
    def __init__(self, enterprise_manager):
        self.enterprise_manager = enterprise_manager
        self._lock = threading.RLock()
        self._compiled_v4 = []  # sorted by -prefixlen: list of (ip_network, policy_dict)
        self._compiled_v6 = []  # sorted by -prefixlen: list of (ip_network, policy_dict)
        self._ip_cache = {}     # norm_ip -> matched policy_dict or None
        self._known_domains = set()
        self._known_domains_seeded = False

        if self.enterprise_manager is not None:
            self.enterprise_manager.register_subnet_change_listener(self.reload_policies)
        self.reload_policies()

    def reload_policies(self):
        """Atomically recompiles IPv4 and IPv6 CIDR networks sorted by longest prefix length first."""
        raw_subnets = self.enterprise_manager.get_subnets() if self.enterprise_manager else []
        v4_list = []
        v6_list = []

        for item in raw_subnets:
            cidr_str = str(item.get("cidr") or "").strip()
            if not cidr_str:
                continue
            try:
                net = ipaddress.ip_network(cidr_str, strict=False)
                pol = {
                    "id": int(item.get("id") or 0),
                    "cidr": str(net),
                    "label": str(item.get("label") or str(net)).strip(),
                    "policy_mode": str(item.get("policy_mode") or "standard").strip().lower(),
                    "block_telemetry": bool(item.get("block_telemetry", False)),
                    "prefix_len": int(net.prefixlen),
                    "ip_version": int(net.version),
                }
                if net.version == 4:
                    v4_list.append((net, pol))
                else:
                    v6_list.append((net, pol))
            except ValueError:
                continue

        v4_list.sort(key=lambda x: (-x[0].prefixlen, str(x[0])))
        v6_list.sort(key=lambda x: (-x[0].prefixlen, str(x[0])))

        with self._lock:
            self._compiled_v4 = v4_list
            self._compiled_v6 = v6_list
            self._ip_cache.clear()

        logger.info(
            "Reloaded Phase 7 SubnetPolicyEngine (%d IPv4 subnets, %d IPv6 subnets).",
            len(v4_list),
            len(v6_list),
        )

    def match_ip(self, client_ip):
        """
        O(1) cached lookup returning the most specific matching subnet policy dict for `client_ip`:
        `{"id", "cidr", "label", "policy_mode", "block_telemetry", "prefix_len", "ip_version"}` or `None`.
        """
        norm_ip = normalize_ip(client_ip)
        if not norm_ip:
            return None

        with self._lock:
            if norm_ip in self._ip_cache:
                return self._ip_cache[norm_ip]

            if not self._compiled_v4 and not self._compiled_v6:
                return None

            matched = None
            try:
                ip_obj = ipaddress.ip_address(norm_ip)
                candidates = self._compiled_v4 if ip_obj.version == 4 else self._compiled_v6
                for net, pol in candidates:
                    if ip_obj in net:
                        matched = pol
                        break
            except ValueError:
                matched = None

            if len(self._ip_cache) > 8192:
                self._ip_cache.clear()
            self._ip_cache[norm_ip] = matched
            return matched

    @staticmethod
    def is_iot_or_device_telemetry(domain):
        """
        Fast in-memory check for device/OS/IoT telemetry domains enforced when
        a subnet has `block_telemetry=True` or `policy_mode='strict_block'`.
        """
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean:
            return False

        if clean in IOT_TELEMETRY_SET:
            return True
        dot_idx = clean.find(".")
        while dot_idx != -1:
            if clean[dot_idx + 1:] in IOT_TELEMETRY_SET:
                return True
            dot_idx = clean.find(".", dot_idx + 1)

        return bool(_TELEMETRY_LABEL_RE.search(clean))

    def seed_known_domains(self, domains_iterable):
        with self._lock:
            for d in (domains_iterable or ()):
                clean = (d or "").lower().strip().rstrip(".").lstrip("*.")
                if clean:
                    self._known_domains.add(clean)
            self._known_domains_seeded = True

    def record_observed_domain(self, domain):
        clean = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        if not clean:
            return
        with self._lock:
            if len(self._known_domains) > 250000:
                self._known_domains.clear()
            self._known_domains.add(clean)

    def is_known_domain(self, domain):
        clean = (domain or "").lower().strip().rstrip(".").lstrip("*.")
        if not clean:
            return True
        with self._lock:
            if clean in self._known_domains:
                return True
            parts = clean.split(".")
            for i in range(1, len(parts) - 1):
                if ".".join(parts[i:]) in self._known_domains:
                    return True
            return False