import logging
import math
import threading
import time
from collections import Counter, deque
from core.clients import normalize_ip
from core.domain_utils import extract_domain_parts

logger = logging.getLogger("BastionTunneling")

# Known legitimate prefixes/substrings that naturally carry high-entropy tokens
EXEMPT_SUBDOMAIN_TOKENS = (
    "_acme-challenge",
    "_domainkey",
    "_dmarc",
    "_spf",
    "_mta-sts",
    "_tls",
    "_srv",
    "_tcp",
    "_udp",
    "_dnslink",
)

# Legitimate high-entropy CDN, push-notification, and cloud telemetry apex domains
EXEMPT_APEX_DOMAINS = {
    "in-addr.arpa",
    "ip6.arpa",
    "apple.com",
    "icloud.com",
    "mzstatic.com",
    "cdn-apple.com",
    "apple-dns.net",
    "push.apple.com",
    "google.com",
    "googleapis.com",
    "gstatic.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gvt1.com",
    "gvt2.com",
    "1e100.net",
    "microsoft.com",
    "windows.com",
    "windowsupdate.com",
    "live.com",
    "office.com",
    "office365.com",
    "sfx.ms",
    "TrafficManager.net".lower(),
    "azureedge.net",
    "amazonaws.com",
    "cloudfront.net",
    "akamaiedge.net",
    "akamaized.net",
    "akadns.net",
    "edgekey.net",
    "edgesuite.net",
    "fastly.net",
    "cloudflare.com",
    "cloudflare.net",
    "nflxvideo.net",
    "fbcdn.net",
    "whatsapp.net",
    "sc-cdn.net",
}


def calculate_shannon_entropy(text):
    """
    Computes Shannon entropy H(X) = -sum(P(x_i) * log2(P(x_i))) in bits per character.
    Dots separating subdomain labels are stripped so only payload characters are measured.
    """
    clean = (text or "").replace(".", "").strip()
    n = len(clean)
    if n <= 1:
        return 0.0
    counts = Counter(clean)
    inv_n = 1.0 / n
    return -sum((c * inv_n) * math.log2(c * inv_n) for c in counts.values())


class TunnelingDetector:
    """
    Real-time, non-blocking in-memory DNS Data Exfiltration & C2 Tunneling detector.
    Evaluates subdomain Shannon entropy and 60-second per-client unique subdomain velocity.
    """
    def __init__(self, enterprise_manager, siem_exporter=None):
        self.enterprise_manager = enterprise_manager
        self.siem_exporter = siem_exporter
        self._lock = threading.RLock()
        # (client_ip, apex_domain) -> deque of (timestamp, subdomain_str, entropy_val)
        self._sliding_windows = {}
        # (client_ip, apex_domain) -> last alert timestamp (prevents alert storms)
        self._alert_cooldowns = {}
        self._recent_alerts_60s = deque(maxlen=60)

    @staticmethod
    def extract_subdomain_and_apex(domain):
        clean = (domain or "").lower().strip().rstrip(".")
        if not clean or clean.endswith((".in-addr.arpa", ".ip6.arpa", ".local", ".lan", ".home", ".internal")):
            return "", clean
        ext = extract_domain_parts(clean)
        if not ext.domain or not ext.suffix:
            return "", clean
        apex = f"{ext.domain}.{ext.suffix}"
        sub = (ext.subdomain or "").strip(".")
        return sub, apex

    def is_exempt_domain(self, domain, subdomain, apex, qtype="A"):
        if not subdomain:
            return True
        if apex in EXEMPT_APEX_DOMAINS:
            return True
        for suf in EXEMPT_APEX_DOMAINS:
            if apex.endswith("." + suf):
                return True
        sub_low = subdomain.lower()
        for tok in EXEMPT_SUBDOMAIN_TOKENS:
            if tok in sub_low or domain.startswith(tok):
                return True
        # Standard short service discovery / SRV / PTR queries
        if qtype in ("PTR", "SRV", "NAPTR", "SOA", "NS"):
            return True
        return False

    def inspect_query(self, client_ip, domain, qtype="A"):
        """
        O(1) in-memory inspection of a DNS query for covert tunneling or data exfiltration.
        Returns a detection dict if flagged, or `None` if benign / disabled.
        """
        if self.enterprise_manager is None:
            return None

        cfg = self.enterprise_manager.config
        if not cfg.get("tunneling_enabled", False):
            return None

        norm_ip = normalize_ip(client_ip)
        if not norm_ip or norm_ip in ("127.0.0.1", "::1"):
            return None

        clean_dom = (domain or "").lower().strip().rstrip(".")
        subdomain, apex = self.extract_subdomain_and_apex(clean_dom)
        if not subdomain or self.is_exempt_domain(clean_dom, subdomain, apex, qtype=qtype):
            return None

        # Strip dots when measuring payload length so multi-label chunks count accurately
        payload_chars = subdomain.replace(".", "")
        sub_len = len(subdomain)
        payload_len = len(payload_chars)
        if payload_len < 12:
            return None

        entropy = round(calculate_shannon_entropy(payload_chars), 2)
        min_len_threshold = int(cfg.get("tunneling_min_length") or 45)
        entropy_threshold = float(cfg.get("tunneling_entropy_threshold") or 3.8)
        auto_isolate = bool(cfg.get("tunneling_auto_isolate", False))

        now = time.time()
        cutoff = now - 60.0
        win_key = (norm_ip, apex)

        triggered_reason = None
        unique_high_ent_count = 0

        with self._lock:
            # Rule 1: Single-packet high-entropy long subdomain exfiltration
            if sub_len >= min_len_threshold and entropy >= entropy_threshold:
                triggered_reason = (
                    f"Subdomain length {sub_len} ≥ {min_len_threshold} & entropy H={entropy:.2f} ≥ {entropy_threshold:.2f}"
                )

            # Rule 2: 60s sliding-window burst of unique high-entropy subdomains under the same apex
            if payload_len >= 16 and entropy >= max(3.2, entropy_threshold - 0.35):
                dq = self._sliding_windows.get(win_key)
                if dq is None:
                    dq = deque(maxlen=120)
                    self._sliding_windows[win_key] = dq
                while dq and dq[0][0] < cutoff:
                    dq.popleft()
                dq.append((now, subdomain, entropy))

                if len(self._sliding_windows) > 4096:
                    stale_keys = [k for k, v in self._sliding_windows.items() if not v or v[-1][0] < cutoff]
                    for k in stale_keys:
                        self._sliding_windows.pop(k, None)

                unique_subs = {item[1] for item in dq}
                unique_high_ent_count = len(unique_subs)
                if not triggered_reason and unique_high_ent_count >= 12:
                    triggered_reason = (
                        f"Tunneling burst: {unique_high_ent_count} unique high-entropy subdomains to {apex} in 60s (H={entropy:.2f})"
                    )

            if not triggered_reason:
                return None

            last_alert = self._alert_cooldowns.get(win_key, 0.0)
            is_new_alert = (now - last_alert) >= 10.0
            if is_new_alert:
                self._alert_cooldowns[win_key] = now

            detection = {
                "timestamp": round(now, 3),
                "client_ip": norm_ip,
                "domain": clean_dom,
                "Apex": apex,
                "subdomain": subdomain,
                "entropy": entropy,
                "sub_length": sub_len,
                "reason": triggered_reason,
                "isolated": auto_isolate,
                "unique_burst_count": unique_high_ent_count,
                "is_new_alert": is_new_alert,
            }

            if is_new_alert:
                self._recent_alerts_60s.appendleft(detection)

        if is_new_alert:
            try:
                self.enterprise_manager.record_tunneling_detection(detection)
            except Exception as e:
                logger.debug("Could not record tunneling detection: %s", e)

            if self.siem_exporter is not None:
                try:
                    self.siem_exporter.emit(
                        event_type="tunneling_alert",
                        severity="HIGH",
                        client_ip=norm_ip,
                        domain=clean_dom,
                        details={
                            "subdomain": subdomain,
                            "apex_domain": apex,
                            "shannon_entropy": entropy,
                            "subdomain_length": sub_len,
                            "unique_subdomains_60s": unique_high_ent_count,
                            "auto_isolated": auto_isolate,
                            "reason": triggered_reason,
                        },
                        cooldown_sec=10.0,
                    )
                except Exception:
                    pass

        return detection

    def get_active_anomalies_60s(self, client_manager=None):
        """Returns recent tunneling alerts formatted for the Live Intelligence Banner."""
        now = time.time()
        cutoff = now - 120.0
        ip_map = {}
        if client_manager is not None:
            try:
                ip_map = client_manager.get_ip_client_map(active_window_sec=900.0)
            except Exception:
                ip_map = {}

        out = []
        seen_keys = set()
        with self._lock:
            while self._recent_alerts_60s and self._recent_alerts_60s[-1]["timestamp"] < cutoff:
                self._recent_alerts_60s.pop()
            snap = list(self._recent_alerts_60s)

        for d in snap:
            cip = d.get("client_ip") or ""
            apex = d.get("Apex") or d.get("domain") or ""
            ukey = f"{cip}:{apex}"
            if ukey in seen_keys:
                continue
            seen_keys.add(ukey)
            cinfo = ip_map.get(cip)
            disp = (cinfo.get("display_name") if cinfo else "") or cip
            iso_tag = " • Client Auto-Isolated" if d.get("isolated") else ""
            out.append({
                "id": f"tunnel:{cip}:{apex}",
                "type": "tunneling_alert",
                "severity": "danger",
                "title": "DNS Tunneling / Exfiltration Alert",
                "client_key": cip,
                "client_name": disp,
                "client_ip": cip,
                "domain": d.get("domain") or apex,
                "metric": f"H={d.get('entropy', 0.0):.2f} • Len={d.get('sub_length', 0)}",
                "detail": f"{d.get('reason', 'High-entropy DNS payload detected')}{iso_tag}",
                "timestamp": d.get("timestamp") or round(now, 1),
            })
        return out[:4]
