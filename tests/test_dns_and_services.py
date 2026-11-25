"""DNS response and in-memory client/group service policy tests."""
import asyncio
import sqlite3
import struct
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import dns.message
import dns.rdatatype
import dns.rcode

from core.clients import ClientManager
from core.resolver import Resolver
from core.server import DNSProxyProtocol, handle_dns_tcp_client
from core.upstream_client import UpstreamClient


class DNSResponseTests(unittest.TestCase):
    def setUp(self):
        self.resolver = Resolver.__new__(Resolver)
        self.resolver.dns_settings = {"blocking_mode": "zero_ip"}

    def test_sinkhole_returns_zero_ipv4_and_ipv6(self):
        for qtype, expected in (("A", "0.0.0.0"), ("AAAA", "::")):
            with self.subTest(qtype=qtype):
                query = dns.message.make_query("blocked.example", qtype)
                answer = self.resolver.create_sinkhole_response(query)
                self.assertEqual(answer.answer[0][0].address, expected)

    def test_sinkhole_nxdomain_mode_returns_nxdomain(self):
        self.resolver.dns_settings["blocking_mode"] = "nxdomain"
        answer = self.resolver.create_sinkhole_response(dns.message.make_query("blocked.example", "A"))
        self.assertEqual(answer.rcode(), dns.rcode.NXDOMAIN)


class DNSListenerTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.query = dns.message.make_query("example.test", "A")
        self.response = dns.message.make_response(self.query).to_wire()
        self.resolver = Mock()
        self.resolver.check_perimeter_source_ip.return_value = True
        self.resolver.resolve_wire_query = AsyncMock(return_value=(self.response, "allow", None))
        self.resolver.is_ai_enabled.return_value = False
        self.engine = Mock()

    async def test_udp_handler_sends_response_for_accepted_query(self):
        protocol = DNSProxyProtocol(self.resolver, self.engine)

        class Transport:
            sent = None

            def sendto(self, data, addr):
                self.sent = (data, addr)

        protocol.transport = Transport()
        await protocol.handle_query(self.query.to_wire(), ("192.168.1.5", 53000))
        self.assertEqual(protocol.transport.sent, (self.response, ("192.168.1.5", 53000)))
        self.resolver.resolve_wire_query.assert_awaited_once()

    async def test_udp_handler_accepts_ipv6_client_address(self):
        protocol = DNSProxyProtocol(self.resolver, self.engine)

        class Transport:
            sent = None

            def sendto(self, data, addr):
                self.sent = (data, addr)

        protocol.transport = Transport()
        await protocol.handle_query(self.query.to_wire(), ("2001:db8::25", 53000))
        self.assertEqual(protocol.transport.sent, (self.response, ("2001:db8::25", 53000)))
        self.resolver.resolve_wire_query.assert_awaited_once()

    async def test_tcp_handler_frames_response_and_closes_connection(self):
        reader = asyncio.StreamReader()
        query_wire = self.query.to_wire()
        reader.feed_data(struct.pack("!H", len(query_wire)) + query_wire)
        reader.feed_eof()

        class Writer:
            def __init__(self):
                self.payload = None
                self.closed = False

            def get_extra_info(self, name):
                return ("192.168.1.5", 53000) if name == "peername" else None

            def write(self, data):
                self.payload = data

            async def drain(self):
                return None

            def close(self):
                self.closed = True

            async def wait_closed(self):
                return None

        writer = Writer()
        await handle_dns_tcp_client(reader, writer, self.resolver, self.engine)
        self.assertEqual(writer.payload, struct.pack("!H", len(self.response)) + self.response)
        self.assertTrue(writer.closed)
        self.resolver.resolve_wire_query.assert_awaited_once()

    async def test_tcp_handler_accepts_ipv6_client_address(self):
        reader = asyncio.StreamReader()
        query_wire = self.query.to_wire()
        reader.feed_data(struct.pack("!H", len(query_wire)) + query_wire)
        reader.feed_eof()

        class Writer:
            payload = None

            def get_extra_info(self, name):
                return ("2001:db8::25", 53000) if name == "peername" else None

            def write(self, data):
                self.payload = data

            async def drain(self):
                return None

            def close(self):
                pass

            async def wait_closed(self):
                return None

        writer = Writer()
        await handle_dns_tcp_client(reader, writer, self.resolver, self.engine)
        self.assertEqual(writer.payload, struct.pack("!H", len(self.response)) + self.response)


class UpstreamFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_all_upstreams_failed_returns_servfail(self):
        events = []
        servfails = []
        client = UpstreamClient(
            record_servfail_fn=lambda: servfails.append(True),
            record_event_fn=lambda *args, **kwargs: events.append((args, kwargs)),
        )
        client.query_single_target = AsyncMock(side_effect=TimeoutError("upstream timeout"))
        query = dns.message.make_query("example.test", "A")
        with self.assertLogs("BastionUpstream", level="ERROR"):
            response_wire = await client.forward_upstream_network(
                query.to_wire(), query_msg=query,
                upstream_targets=[{"raw": "192.0.2.53", "proto": "udp", "host": "192.0.2.53", "port": 53, "label": "test upstream"}],
            )
        response = dns.message.from_wire(response_wire)
        self.assertEqual(response.rcode(), dns.rcode.SERVFAIL)
        self.assertEqual(servfails, [True])
        self.assertTrue(any(args[0] == "upstream_failure" for args, _kwargs in events))


class ClientServicePolicyTests(unittest.TestCase):
    def setUp(self):
        self.manager = ClientManager.__new__(ClientManager)
        self.manager._lock = threading.RLock()
        self.manager.all_group_id = 1
        self.manager.groups_by_id = {1: {"id": 1, "name": "All"}, 2: {"id": 2, "name": "Family"}}
        self.manager.group_blocked_services = {1: set(), 2: {"youtube"}}
        self.manager.timed_group_service_overrides = {}
        self.manager.client_blocked_services = {}
        self.manager.timed_client_service_overrides = {}
        self.manager.compiled_group_policies = {}
        self.manager.compiled_client_policies = {}
        self.manager.by_ip = {"192.168.1.8": "aa:bb:cc:dd:ee:ff"}
        self.manager.by_mac = {}
        self.manager.ips_by_mac = {}
        self.manager._rebuild_compiled_policies_locked()
        self.manager._rebuild_compiled_client_policies_locked()

    def test_group_service_blocks_apex_and_subdomains(self):
        self.assertEqual(self.manager.match_blocked_service("youtube.com", "192.168.1.8", {2}), ("YouTube", "Family"))
        self.assertEqual(self.manager.match_blocked_service("example.com", "192.168.1.8", {2}), (None, None))

    def test_group_timed_overlay_can_add_and_remove_service(self):
        self.manager.set_timed_service_overlays({2: {"facebook": True}}, {})
        self.assertEqual(self.manager.match_blocked_service("facebook.com", "192.168.1.8", {2})[0], "Facebook")
        self.manager.set_timed_service_overlays({2: {"youtube": False}}, {})
        self.assertEqual(self.manager.match_blocked_service("youtube.com", "192.168.1.8", {2}), (None, None))

    def test_client_block_takes_precedence_over_inherited_group_block(self):
        self.manager.client_blocked_services["192.168.1.8"] = {"youtube"}
        self.manager._rebuild_compiled_client_policies_locked()
        self.assertEqual(self.manager.match_blocked_service("youtube.com", "192.168.1.8", {2}), ("YouTube", "Client"))


class TimedServiceSchemaMigrationTests(unittest.TestCase):
    def test_legacy_timed_service_rows_gain_schedule_columns_and_keep_timer(self):
        from core.blocklists import ensure_timed_service_policies_schema

        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "legacy.db"
            conn = sqlite3.connect(db_path)
            conn.execute("""
                CREATE TABLE timed_service_policies (
                    scope_type TEXT NOT NULL,
                    scope_id TEXT NOT NULL,
                    service_id TEXT NOT NULL,
                    blocked INTEGER NOT NULL DEFAULT 1,
                    expires_at REAL DEFAULT NULL,
                    PRIMARY KEY (scope_type, scope_id, service_id)
                )
            """)
            conn.execute("INSERT INTO timed_service_policies VALUES ('group', '2', 'youtube', 1, 12345)")

            ensure_timed_service_policies_schema(conn)
            columns = {row[1] for row in conn.execute("PRAGMA table_info(timed_service_policies)")}
            row = conn.execute("SELECT * FROM timed_service_policies").fetchone()
            self.assertTrue({"duration_mode", "schedule_start_min", "schedule_end_min", "schedule_days", "timezone"}.issubset(columns))
            self.assertEqual(row[4], 12345)
            self.assertEqual(row[5], "timer")

            before = conn.execute("SELECT * FROM timed_service_policies").fetchall()
            ensure_timed_service_policies_schema(conn)
            self.assertEqual(conn.execute("SELECT * FROM timed_service_policies").fetchall(), before)
            conn.close()


if __name__ == "__main__":
    unittest.main()
