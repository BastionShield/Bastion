#!/usr/bin/env python3
import asyncio
import argparse
import errno
import logging
import os
import socket
import sqlite3
import sys
import threading
import time
import http.server
from contextlib import closing

BASE_DIR = os.path.abspath(os.path.dirname(__file__))
sys.path.insert(0, BASE_DIR)

from core.guards import Guards
from core.cache import Cache
from core.clients import ClientManager
from core.enterprise import EnterpriseManager
from core.siem_exporter import SIEMExporter
from core.tunneling_detector import TunnelingDetector
from core.subnet_policy import SubnetPolicyEngine
from core.device_fingerprint import DeviceFingerprintManager
from core.engine import Engine
from core.domain_enrichment import DomainEnrichmentManager
from core.resolver import Resolver
from core.server import (
    DNSProxyProtocol,
    create_dns_listener_sockets,
    handle_dns_tcp_client,
)
from web.app import BastionDashboardHandler

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    handlers=[logging.StreamHandler(sys.stdout)]
)
logger = logging.getLogger("BastionMain")


def detect_local_ip():
    """Auto-detects the primary LAN IP address of this machine."""
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("1.1.1.1", 80))
            return s.getsockname()[0]
    except Exception:
        return "0.0.0.0"


def port_in_use_message(port, error):
    return (
        f"Error: DNS port {port} is already in use, so Bastion cannot start ({error}).\n"
        "Another DNS service (for example systemd-resolved or dnsmasq) or a second copy of Bastion may be using it.\n"
        f"To find it on Linux, run:  sudo ss -lntup '( sport = :{port} )'\n"
        "Decide which service should provide DNS before you stop or reconfigure one. See "
        "docs/wiki/Installation-and-First-Run.md (port 53 conflicts).\n"
        "For testing only, --port selects a different DNS port."
    )


def run_dashboard_thread(port=8080, host="0.0.0.0"):
    """Runs the Bastion web dashboard HTTP server in a background daemon thread."""
    server_address = (host, port)
    httpd = http.server.ThreadingHTTPServer(server_address, BastionDashboardHandler)
    logger.info(f"Bastion web dashboard active at http://{host}:{port}")
    httpd.serve_forever()


class Bastion:
    def __init__(self, upstream="1.1.1.1", port=53, dash_port=8080, aggression=7, model="gemini-3.5-flash-lite", data_dir=None):
        self.start_time = time.time()
        self.server_ip = detect_local_ip()
        self.upstream = upstream
        self.port = port
        self.dash_port = dash_port
        self.aggression = aggression
        self.model = model
        self._dns_udp_transport = None
        self._dns_tcp_server = None
        self._dns_ipv6_enabled = False
        data_path = os.path.abspath(data_dir or os.environ.get("BASTION_DATA_DIR") or os.path.join(BASE_DIR, "data"))
        os.makedirs(data_path, exist_ok=True)

        db_path = os.path.join(data_path, "cache.db")
        shield_db_path = os.path.join(data_path, "shield.db")
        nb_path = os.path.join(data_path, "never_block.txt")

        self.guards = Guards(never_block_path=nb_path)
        self.cache = Cache(db_path=db_path)
        self.client_manager = ClientManager(db_path=db_path, shield_db_path=shield_db_path)
        # Restore saved Allow/Block rules now, before any DNS listener can start.
        self._load_saved_custom_rules(db_path)
        self.enterprise_manager = EnterpriseManager(shield_db_path=shield_db_path)
        self.siem_exporter = SIEMExporter(enterprise_manager=self.enterprise_manager)
        self.tunneling_detector = TunnelingDetector(
            enterprise_manager=self.enterprise_manager,
            siem_exporter=self.siem_exporter,
        )
        self.subnet_policy_engine = SubnetPolicyEngine(enterprise_manager=self.enterprise_manager)
        self.device_fingerprint = DeviceFingerprintManager(
            shield_db_path=shield_db_path,
            cache_db_path=db_path,
            client_manager=self.client_manager,
        )

        # Load any persisted settings from SQLite meta table
        self._load_persisted_settings(db_path)

        self.resolver = Resolver(
            guards=self.guards,
            cache=self.cache,
            upstream_ip=self.upstream,
            client_manager=self.client_manager,
            server_ip=self.server_ip,
            listen_port=self.port,
            enterprise_manager=self.enterprise_manager,
            siem_exporter=self.siem_exporter,
            tunneling_detector=self.tunneling_detector,
            subnet_policy_engine=self.subnet_policy_engine,
            device_fingerprint=self.device_fingerprint,
        )
        self.engine = Engine(guards=self.guards, db_path=db_path, aggression=self.aggression, model=self.model)
        self.engine.operational_log = self.resolver.operational_log
        self.engine.on_verdicts_changed = self.resolver.invalidate_verdict_cache
        self.domain_insights = DomainEnrichmentManager(db_path, self.guards)
        self.domain_insights.operational_log = self.resolver.operational_log
        self.domain_insights.enabled_predicate = self.engine.is_ready
        self.engine.on_domain_review = self.domain_insights.record_automatic_review

        # Hydrate Experimental AI runtime ONLY if explicitly configured & enabled in shield.db
        self._hydrate_explicit_experimental_ai(shield_db_path)

        BastionDashboardHandler.bastion_app = self
        BastionDashboardHandler.warden_app = self

    def _load_saved_custom_rules(self, db_path):
        def resolve_group_id(raw_group_id):
            with self.client_manager._lock:
                return self.client_manager.resolve_group_id_locked(raw_group_id)

        try:
            count = self.guards.load_saved_rules(db_path, resolve_group_id=resolve_group_id)
            logger.info("Loaded %d saved custom domain rules.", count)
        except Exception:
            # Keep DNS available, but make the reduced enforcement obvious.
            logger.exception(
                "Could not load saved custom rules; Block and group-scoped rules are NOT being enforced."
            )

    def get_dns_listener_status(self):
        udp = self._dns_udp_transport
        tcp = self._dns_tcp_server
        udp_ready = bool(udp is not None and not udp.is_closing())
        try:
            tcp_ready = bool(tcp is not None and tcp.is_serving())
        except Exception:
            tcp_ready = False
        return {
            "udp": udp_ready,
            "tcp": tcp_ready,
            "ipv6": bool(self._dns_ipv6_enabled),
            "port": int(self.port),
            "state": "ready" if udp_ready and tcp_ready else "starting" if udp is None and tcp is None else "degraded",
        }

    def _hydrate_explicit_experimental_ai(self, shield_db_path):
        try:
            if not os.path.exists(shield_db_path):
                return
            with closing(sqlite3.connect(shield_db_path, timeout=15.0)) as sconn:
                sconn.row_factory = sqlite3.Row
                sconn.execute("CREATE TABLE IF NOT EXISTS dns_settings (key TEXT PRIMARY KEY, value TEXT)")
                rows = dict(sconn.execute("SELECT key, value FROM dns_settings").fetchall())
            saved_key = (rows.get("gemini_api_key") or "").strip()
            saved_enabled = str(rows.get("ai_enabled") or "0").strip().lower() in ("1", "true", "yes", "on")
            if saved_enabled and saved_key:
                self.engine.configure_runtime(
                    api_key=saved_key,
                    enabled=True,
                    model=self.model,
                    aggression=self.aggression,
                )
                self.resolver.update_runtime_flags(ai_enabled=True)
            else:
                self.engine.configure_runtime(api_key=saved_key, enabled=False)
                self.resolver.update_runtime_flags(ai_enabled=False)
        except Exception as e:
            logger.debug("Experimental AI hydration skipped: %s", e)

    def _load_persisted_settings(self, db_path):
        try:
            with closing(sqlite3.connect(db_path, timeout=15.0)) as conn:
                conn.row_factory = sqlite3.Row
                conn.execute("CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT)")
                rows = dict(conn.execute("SELECT key, value FROM meta").fetchall())
                if rows.get("upstream"):
                    self.upstream = rows["upstream"].strip()
                if rows.get("aggression"):
                    self.aggression = int(rows["aggression"])
                if rows.get("model"):
                    self.model = rows["model"].strip()
                if rows.get("server_ip"):
                    self.server_ip = rows["server_ip"].strip()
        except Exception as e:
            logger.debug("Could not load persisted settings from meta: %s", e)

    async def run(self):
        loop = asyncio.get_running_loop()
        udp_socket = None
        tcp_socket = None
        udp_transport = None
        tcp_server = None
        background_tasks = []
        try:
            udp_socket, tcp_socket, ipv6_enabled = create_dns_listener_sockets(self.port)
            if not ipv6_enabled:
                logger.warning(
                    "IPv6 is unavailable for DNS listeners; Bastion is running IPv4-only. "
                    "IPv6 clients will not be filtered by this instance."
                )

            udp_transport, _ = await loop.create_datagram_endpoint(
                lambda: DNSProxyProtocol(resolver=self.resolver, engine=self.engine),
                sock=udp_socket,
            )
            self._dns_udp_transport = udp_transport
            udp_socket = None  # The asyncio transport owns the socket now.

            tcp_server = await asyncio.start_server(
                lambda r, w: handle_dns_tcp_client(r, w, self.resolver, self.engine),
                sock=tcp_socket,
            )
            self._dns_tcp_server = tcp_server
            self._dns_ipv6_enabled = bool(ipv6_enabled)
            tcp_socket = None  # The asyncio server owns the socket now.

            logger.info(
                f"Starting Bastion {'dual-stack' if ipv6_enabled else 'IPv4-only'} UDP + TCP DNS listeners on port {self.port} "
                f"(LAN IP: {self.server_ip}, Active Upstreams: {', '.join(self.resolver._upstream_servers)})..."
            )

            background_tasks = [
                asyncio.create_task(self.engine.process_queue_loop()),
                asyncio.create_task(self.client_manager.discovery_loop(interval=12.0)),
                asyncio.create_task(self.resolver.bypass_expiry_loop(interval=15.0)),
                asyncio.create_task(self.resolver.vitals_sampler_loop(interval=1.0)),
                asyncio.create_task(self.siem_exporter.worker_loop()),
            ]

            dash_thread = threading.Thread(target=run_dashboard_thread, args=(self.dash_port,), daemon=True)
            dash_thread.start()
            # Runs on its own thread so deleting old history never blocks DNS answers.
            self.resolver.history_retention.start()

            logger.info(
                f"Bastion {'dual-stack' if ipv6_enabled else 'IPv4-only'} TCP DNS listener active on port {self.port}"
            )
            async with tcp_server:
                await tcp_server.serve_forever()
        finally:
            self._dns_udp_transport = None
            self._dns_tcp_server = None
            self._dns_ipv6_enabled = False
            if udp_transport is not None:
                udp_transport.close()
            elif udp_socket is not None:
                udp_socket.close()
            if tcp_server is not None:
                tcp_server.close()
                await tcp_server.wait_closed()
            elif tcp_socket is not None:
                tcp_socket.close()
            self.resolver.history_retention.stop()
            for t in background_tasks:
                t.cancel()
            if background_tasks:
                await asyncio.gather(*background_tasks, return_exceptions=True)
            await self.resolver.upstream_client.close()

# Backward-compatible class alias
WardenDNS = Bastion


def main():
    parser = argparse.ArgumentParser(description="Bastion: Autonomous AI-driven DNS filtering & Shield engine.")
    parser.add_argument("--port", type=int, default=53, help="Port to bind DNS proxy listener (default: 53)")
    parser.add_argument("--dash-port", type=int, default=8080, help="Port for web dashboard (default: 8080)")
    parser.add_argument("--upstream", type=str, default="1.1.1.1", help="Upstream forwarder IP (default: 1.1.1.1)")
    parser.add_argument("--aggression", type=int, default=7, help="AI evaluation aggression level 1-10 (default: 7)")
    parser.add_argument("--model", type=str, default="gemini-3.5-flash-lite", help="Gemini model to use (default: gemini-3.5-flash-lite)")
    parser.add_argument("--allow", type=str, help="Permanently add a domain to never-block overrides and exit")

    args = parser.parse_args()

    if args.allow:
        guards = Guards()
        ok, msg = guards.add_never_block(args.allow, source="CLI Override")
        if ok:
            print(f"Success: Added '{msg}' to data/never_block.txt safety overrides.")
            sys.exit(0)
        else:
            print(f"Error: {msg}")
            sys.exit(1)

    bastion = Bastion(
        upstream=args.upstream,
        port=args.port,
        dash_port=args.dash_port,
        aggression=args.aggression,
        model=args.model,
    )

    try:
        asyncio.run(bastion.run())
    except PermissionError:
        print("Error: Binding to port 53 requires root/sudo privileges. Run with sudo.")
        sys.exit(1)
    except OSError as e:
        if e.errno != errno.EADDRINUSE:
            raise
        print(port_in_use_message(args.port, e), file=sys.stderr)
        sys.exit(1)
    except KeyboardInterrupt:
        logger.info("Bastion stopped by user.")


if __name__ == "__main__":
    main()
