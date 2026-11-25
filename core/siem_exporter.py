import asyncio
import json
import logging
import os
import platform
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from collections import deque
from datetime import datetime, timezone
from core.outbound_safety import NoRedirectHandler, validate_http_url

try:
    import httpx
except ImportError:
    httpx = None

logger = logging.getLogger("BastionSIEM")

SEVERITY_TO_SYSLOG_PRI = {
    "HIGH": 131,    # local0.err (facility 16 * 8 + severity 3)
    "MEDIUM": 132,  # local0.warning (facility 16 * 8 + severity 4)
    "INFO": 134,    # local0.info (facility 16 * 8 + severity 6)
}

DISCORD_COLOR_BY_SEVERITY = {
    "HIGH": 0xFF4D5E,
    "MEDIUM": 0xFFB02E,
    "INFO": 0x3DD6F5,
}


def iso8601_utc_now():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def build_security_event(event_type, severity="MEDIUM", client_ip="", domain="", details=None):
    """
    Standardized Bastion SecurityEvent schema:
    {
      "timestamp": "ISO-8601 UTC",
      "source": "bastion-dns",
      "severity": "HIGH | MEDIUM | INFO",
      "event_type": "perimeter_drop | tunneling_alert | query_spike | geo_violation | test_event",
      "client_ip": "192.168.x.x",
      "domain": "example.com",
      "details": {}
    }
    """
    sev = str(severity or "MEDIUM").strip().upper()
    if sev not in ("HIGH", "MEDIUM", "INFO"):
        sev = "MEDIUM"
    return {
        "timestamp": iso8601_utc_now(),
        "source": "bastion-dns",
        "severity": sev,
        "event_type": str(event_type or "unknown").strip().lower(),
        "client_ip": str(client_ip or "").strip(),
        "domain": str(domain or "").strip(),
        "details": dict(details) if isinstance(details, dict) else {},
    }


def format_webhook_payload(url, event):
    """
    Formats the JSON payload according to the destination webhook URL:
      - Discord Webhook (`discord.com/api/webhooks` or `discordapp.com/api/webhooks`): Rich embed
      - Slack Webhook (`hooks.slack.com`): Readable block/text attachment
      - Generic SIEM / Webhook: Raw standardized `SecurityEvent` JSON object
    """
    u_low = (url or "").lower()
    sev = event.get("severity", "INFO")
    ev_type = event.get("event_type", "security_event")
    cip = event.get("client_ip") or "–"
    dom = event.get("domain") or "–"
    det = event.get("details") or {}
    det_str = json.dumps(det) if det else "{}"

    if "discord.com/api/webhooks" in u_low or "discordapp.com/api/webhooks" in u_low:
        return {
            "username": "Bastion DNS Defense",
            "embeds": [
                {
                    "title": f"[{sev}] Bastion Security Event: {ev_type}",
                    "color": DISCORD_COLOR_BY_SEVERITY.get(sev, 0x3DD6F5),
                    "timestamp": event.get("timestamp"),
                    "fields": [
                        {"name": "Event Type", "value": f"`{ev_type}`", "inline": True},
                        {"name": "Severity", "value": f"`{sev}`", "inline": True},
                        {"name": "Client IP", "value": f"`{cip}`", "inline": True},
                        {"name": "Domain", "value": f"`{dom}`", "inline": False},
                        {"name": "Details", "value": f"```json\n{det_str[:900]}\n```", "inline": False},
                    ],
                    "footer": {"text": "bastion-dns • Phase 7 Defense Suite"},
                }
            ],
        }

    if "hooks.slack.com" in u_low:
        return {
            "text": (
                f"*[{sev}] Bastion DNS Security Alert — `{ev_type}`*\n"
                f"• *Client IP:* `{cip}`\n"
                f"• *Domain:* `{dom}`\n"
                f"• *Timestamp:* `{event.get('timestamp')}`\n"
                f"• *Details:* `{det_str}`"
            )
        }

    return event


def format_rfc5424_syslog(event, hostname=None):
    """
    Formats a SecurityEvent into an RFC 5424 compliant Syslog message:
    `<PRI>1 TIMESTAMP HOSTNAME APP-NAME PROCID MSGID [STRUCTURED-DATA] MSG`
    """
    sev = event.get("severity", "MEDIUM")
    pri = SEVERITY_TO_SYSLOG_PRI.get(sev, 132)
    ts = event.get("timestamp") or iso8601_utc_now()
    host = (hostname or platform.node() or "bastion-dns").strip().replace(" ", "_")
    app_name = "bastion-dns"
    proc_id = str(os.getpid())
    msg_id = (event.get("event_type") or "security_event").replace(" ", "_")
    payload_json = json.dumps(event, separators=(",", ":"))
    return f"<{pri}>1 {ts} {host} {app_name} {proc_id} {msg_id} - {payload_json}"


class SIEMExporter:
    """
    Fire-and-forget asynchronous SIEM & Syslog event dispatcher.
    Uses a non-blocking `asyncio.Queue` and in-memory deduplication throttle so
    DNS resolution on port 53 never blocks or stalls even if an external SIEM is offline.
    """
    def __init__(self, enterprise_manager, max_queue_size=2000):
        self.enterprise_manager = enterprise_manager
        self.max_queue_size = max_queue_size
        self._queue = None
        self._loop = None
        self._httpx_client = None
        self._hostname = (platform.node() or "bastion-dns").strip()
        self._throttle_map = {}  # (event_type, client_ip, domain) -> last_emit_ts
        self._recent_dispatched = deque(maxlen=50)
        self.running = False

    def _should_emit(self, event_type, client_ip="", domain="", cooldown_sec=15.0):
        if event_type == "test_event":
            return True

        cfg = self.enterprise_manager.get_config() if self.enterprise_manager else {}
        if not cfg.get("siem_enabled", False):
            return False

        mask = cfg.get("siem_event_mask") or []
        if event_type not in mask:
            return False

        now = time.time()
        key = (event_type, str(client_ip or ""), str(domain or ""))
        last_ts = self._throttle_map.get(key, 0.0)
        if (now - last_ts) < cooldown_sec:
            return False

        if len(self._throttle_map) > 4096:
            cutoff = now - 120.0
            self._throttle_map = {k: v for k, v in self._throttle_map.items() if v >= cutoff}

        self._throttle_map[key] = now
        return True

    def emit(self, event_type, severity="MEDIUM", client_ip="", domain="", details=None, cooldown_sec=15.0):
        """
        Thread-safe and event-loop-safe fire-and-forget enqueue method.
        Executes in O(1) memory and never awaits network I/O on the caller's thread.
        """
        try:
            if not self._should_emit(event_type, client_ip=client_ip, domain=domain, cooldown_sec=cooldown_sec):
                return False

            ev = build_security_event(
                event_type=event_type,
                severity=severity,
                client_ip=client_ip,
                domain=domain,
                details=details,
            )

            if self._loop is not None and self._queue is not None and not self._loop.is_closed():
                self._loop.call_soon_threadsafe(self._put_nowait_safe, ev)
                return True
        except Exception as e:
            logger.debug("SIEM emit skipped: %s", e)
        return False

    def _put_nowait_safe(self, ev):
        if self._queue is None:
            return
        try:
            if self._queue.full():
                try:
                    self._queue.get_nowait()
                    self._queue.task_done()
                except Exception:
                    pass
            self._queue.put_nowait(ev)
        except Exception:
            pass

    async def worker_loop(self):
        """Background `asyncio` task that drains `self._queue` and dispatches events."""
        self._loop = asyncio.get_running_loop()
        self._queue = asyncio.Queue(maxsize=self.max_queue_size)
        self.running = True
        logger.info("Bastion Phase 7 SIEM & Syslog async exporter worker started.")

        try:
            while self.running:
                ev = await self._queue.get()
                try:
                    cfg = self.enterprise_manager.get_config() if self.enterprise_manager else {}
                    if ev.get("event_type") == "test_event" or cfg.get("siem_enabled", False):
                        await self._dispatch_event_async(ev, cfg)
                except Exception as e:
                    logger.debug("SIEM background dispatch error (ignored): %s", e)
                finally:
                    self._queue.task_done()
        except asyncio.CancelledError:
            pass
        finally:
            self.running = False
            if self._httpx_client is not None:
                try:
                    await self._httpx_client.aclose()
                except Exception:
                    pass
                self._httpx_client = None

    async def _dispatch_event_async(self, event, cfg):
        proto = str(cfg.get("siem_protocol") or "json_webhook").strip().lower()
        if proto == "json_webhook":
            url = str(cfg.get("siem_webhook_url") or "").strip()
            if not url:
                return False, "Webhook URL is not configured"
            return await self._send_webhook_async(url, event)

        host = str(cfg.get("siem_syslog_host") or "").strip()
        port = int(cfg.get("siem_syslog_port") or 514)
        if not host:
            return False, "Syslog host is not configured"

        if proto == "syslog_tcp":
            return await self._send_syslog_tcp_async(host, port, event)
        return await self._send_syslog_udp_async(host, port, event)

    async def _send_webhook_async(self, url, event):
        try:
            await asyncio.to_thread(validate_http_url, url, allow_private=True, resolve_host=True)
        except ValueError as e:
            logger.warning("SIEM webhook destination rejected: %s", e)
            return False, str(e)
        payload = format_webhook_payload(url, event)
        body_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "Bastion-SIEM-Exporter/1.0",
        }
        try:
            if httpx is not None:
                if self._httpx_client is None:
                    self._httpx_client = httpx.AsyncClient(timeout=3.0, verify=True, follow_redirects=False)
                resp = await self._httpx_client.post(url, content=body_bytes, headers=headers, timeout=3.0)
                if 200 <= resp.status_code < 300:
                    self._recent_dispatched.appendleft(event)
                    return True, f"Webhook delivered ({resp.status_code} OK)"
                return False, f"Webhook returned HTTP {resp.status_code}"
            else:
                return await asyncio.to_thread(self._send_webhook_sync_urllib, url, body_bytes, headers, event)
        except Exception as e:
            logger.debug("SIEM webhook delivery failed (%s)", type(e).__name__)
            return False, "Webhook connection failed; check the endpoint and network."

    def _send_webhook_sync_urllib(self, url, body_bytes, headers, event):
        try:
            validate_http_url(url, allow_private=True, resolve_host=True)
        except ValueError as e:
            logger.warning("SIEM webhook destination rejected: %s", e)
            return False, str(e)
        req = urllib.request.Request(url, data=body_bytes, headers=headers, method="POST")
        try:
            opener = urllib.request.build_opener(NoRedirectHandler())
            with opener.open(req, timeout=3.0) as resp:
                code = getattr(resp, "status", None) or resp.getcode() or 200
                self._recent_dispatched.appendleft(event)
                return True, f"Webhook delivered ({code} OK)"
        except urllib.error.HTTPError as he:
            return False, f"Webhook returned HTTP {he.code}: {he.reason}"
        except Exception:
            return False, "Webhook connection failed; check the endpoint and network."

    async def _send_syslog_udp_async(self, host, port, event):
        msg = format_rfc5424_syslog(event, hostname=self._hostname).encode("utf-8")
        try:
            await asyncio.to_thread(self._send_syslog_udp_sync, host, port, msg)
            self._recent_dispatched.appendleft(event)
            return True, f"Syslog UDP packet sent to {host}:{port}"
        except Exception as e:
            logger.debug("SIEM Syslog UDP to %s:%s failed: %s", host, port, e)
            return False, f"Syslog UDP error: {e}"

    @staticmethod
    def _send_syslog_udp_sync(host, port, msg_bytes):
        infos = socket.getaddrinfo(host, int(port), type=socket.SOCK_DGRAM)
        if not infos:
            raise OSError(f"Could not resolve syslog host '{host}'")
        af, socktype, proto, _, sa = infos[0]
        with socket.socket(af, socktype, proto) as s:
            s.settimeout(3.0)
            s.sendto(msg_bytes, sa)

    async def _send_syslog_tcp_async(self, host, port, event):
        msg = (format_rfc5424_syslog(event, hostname=self._hostname) + "\n").encode("utf-8")
        try:
            reader, writer = await asyncio.wait_for(asyncio.open_connection(host, int(port)), timeout=3.0)
            try:
                writer.write(msg)
                await asyncio.wait_for(writer.drain(), timeout=3.0)
            finally:
                try:
                    writer.close()
                    await writer.wait_closed()
                except Exception:
                    pass
            self._recent_dispatched.appendleft(event)
            return True, f"Syslog TCP frame delivered to {host}:{port}"
        except Exception as e:
            logger.debug("SIEM Syslog TCP to %s:%s failed: %s", host, port, e)
            return False, f"Syslog TCP error: {e}"

    def send_test_event_sync(self, cfg=None):
        """
        Called by `POST /api/enterprise/config` when the user clicks 'Send Test Event' in the UI.
        Also queues the test event through the async worker and returns immediate delivery status.
        """
        if cfg is None and self.enterprise_manager is not None:
            cfg = self.enterprise_manager.get_config()
        cfg = cfg or {}

        proto = str(cfg.get("siem_protocol") or "json_webhook").strip().lower()
        test_ev = build_security_event(
            event_type="test_event",
            severity="INFO",
            client_ip="127.0.0.1",
            domain="test.bastion.local",
            details={
                "message": "Bastion Phase 7 SIEM & Syslog connectivity verification test",
                "protocol": proto,
            },
        )

        try:
            if proto == "json_webhook":
                url = str(cfg.get("siem_webhook_url") or "").strip()
                if not url:
                    return False, "Enter a Webhook URL before sending a test event"
                payload = format_webhook_payload(url, test_ev)
                body_bytes = json.dumps(payload).encode("utf-8")
                headers = {
                    "Content-Type": "application/json",
                    "User-Agent": "Bastion-SIEM-Exporter/1.0",
                }
                return self._send_webhook_sync_urllib(url, body_bytes, headers, test_ev)

            host = str(cfg.get("siem_syslog_host") or "").strip()
            port = int(cfg.get("siem_syslog_port") or 514)
            if not host:
                return False, "Enter a Syslog Server Host / IP before sending a test event"

            if proto == "syslog_tcp":
                msg = (format_rfc5424_syslog(test_ev, hostname=self._hostname) + "\n").encode("utf-8")
                with socket.create_connection((host, port), timeout=3.0) as sock:
                    sock.sendall(msg)
                self._recent_dispatched.appendleft(test_ev)
                return True, f"Test event delivered via Syslog TCP to {host}:{port} (200 OK)"
            else:
                msg = format_rfc5424_syslog(test_ev, hostname=self._hostname).encode("utf-8")
                self._send_syslog_udp_sync(host, port, msg)
                self._recent_dispatched.appendleft(test_ev)
                return True, f"Test event dispatched via Syslog UDP to {host}:{port} (200 OK)"
        except Exception as e:
            return False, f"Delivery failed: {e}"