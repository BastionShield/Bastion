import asyncio
import sqlite3
import struct
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from core.policy_engine import PolicyEngine
from core.resolver import Resolver
from core.server import DNSProxyProtocol, handle_dns_tcp_client


def make_answer(query, records, rcode=dns.rcode.NOERROR):
    """Builds an A response with `records` addresses."""
    reply = dns.message.make_response(query, recursion_available=True)
    reply.set_rcode(rcode)
    if records:
        addresses = [f"10.{i // 250}.{i % 250}.1" for i in range(records)]
        reply.answer.append(
            dns.rrset.from_text(query.question[0].name, 60, "IN", "A", *addresses)
        )
    return reply.to_wire(max_size=65535)


class UDPTruncationTests(unittest.IsolatedAsyncioTestCase):
    async def send_over_udp(self, query, response_wire):
        resolver = Mock()
        resolver.check_perimeter_source_ip.return_value = True
        resolver.resolve_wire_query = AsyncMock(return_value=(response_wire, "allow", "x"))
        protocol = DNSProxyProtocol(resolver, Mock())
        protocol.transport = Mock()
        await protocol.handle_query(query.to_wire(), ("192.168.1.5", 53000))
        protocol.transport.sendto.assert_called_once()
        return protocol.transport.sendto.call_args.args[0]

    def assert_truncated(self, query, sent, limit):
        self.assertLessEqual(len(sent), limit)
        reply = dns.message.from_wire(sent)
        self.assertTrue(reply.flags & dns.flags.TC)
        self.assertTrue(reply.flags & dns.flags.QR)
        self.assertTrue(reply.flags & dns.flags.RA)
        self.assertEqual(reply.id, query.id)
        self.assertEqual(reply.question, query.question)
        self.assertEqual(reply.answer, [])
        self.assertTrue(query.is_response(reply))
        return reply

    async def test_non_edns_client_gets_truncated_reply_over_512_bytes(self):
        query = dns.message.make_query("big.example", "A")
        full = make_answer(query, 120)
        self.assertGreater(len(full), 512)
        reply = self.assert_truncated(query, await self.send_over_udp(query, full), 512)
        self.assertEqual(reply.edns, -1)

    async def test_small_reply_is_sent_byte_for_byte(self):
        query = dns.message.make_query("small.example", "A")
        full = make_answer(query, 3)
        self.assertEqual(await self.send_over_udp(query, full), full)

    async def test_exact_512_byte_limit(self):
        query = dns.message.make_query("edge.example", "A")
        base = make_answer(query, 1)
        # Datagram length alone decides; unchanged bytes must not be re-encoded.
        exact = base + b"\0" * (512 - len(base))
        self.assertEqual(await self.send_over_udp(query, exact), exact)
        self.assert_truncated(query, await self.send_over_udp(query, exact + b"\0"), 512)

    async def test_edns_client_buffer_is_honored(self):
        query = dns.message.make_query("edns.example", "A", use_edns=0, payload=1232)
        full = make_answer(query, 50)
        self.assertTrue(512 < len(full) <= 1232)
        self.assertEqual(await self.send_over_udp(query, full), full)

    async def test_edns_buffer_smaller_than_reply_truncates(self):
        query = dns.message.make_query("edns.example", "A", use_edns=0, payload=700)
        full = make_answer(query, 60)
        self.assertGreater(len(full), 700)
        reply = self.assert_truncated(query, await self.send_over_udp(query, full), 700)
        self.assertEqual(reply.edns, 0)

    async def test_large_edns_buffer_is_capped_at_1232(self):
        query = dns.message.make_query("cap.example", "A", use_edns=0, payload=4096,
                                       want_dnssec=True)
        full = make_answer(query, 100)
        self.assertTrue(1232 < len(full) < 4096)
        reply = self.assert_truncated(query, await self.send_over_udp(query, full), 1232)
        self.assertEqual(reply.payload, 1232)
        self.assertTrue(reply.ednsflags & dns.flags.DO)

    async def test_edns_buffer_below_512_is_treated_as_512(self):
        query = dns.message.make_query("tiny.example", "A", use_edns=0, payload=100)
        full = make_answer(query, 20)
        self.assertTrue(100 < len(full) <= 512)
        self.assertEqual(await self.send_over_udp(query, full), full)

    async def test_truncated_reply_keeps_response_code(self):
        query = dns.message.make_query("nx.example", "A")
        full = make_answer(query, 120, rcode=dns.rcode.NXDOMAIN)
        reply = self.assert_truncated(query, await self.send_over_udp(query, full), 512)
        self.assertEqual(reply.rcode(), dns.rcode.NXDOMAIN)

    async def test_tcp_reply_is_never_truncated(self):
        query = dns.message.make_query("big.example", "A")
        full = make_answer(query, 120)
        resolver = Mock()
        resolver.check_perimeter_source_ip.return_value = True
        resolver.resolve_wire_query = AsyncMock(return_value=(full, "allow", "x"))
        reader = asyncio.StreamReader()
        wire = query.to_wire()
        reader.feed_data(struct.pack("!H", len(wire)) + wire)
        reader.feed_eof()
        writer = Mock()
        writer.get_extra_info.return_value = ("192.168.1.5", 53000)
        writer.drain = AsyncMock()
        writer.wait_closed = AsyncMock()
        await handle_dns_tcp_client(reader, writer, resolver, Mock())
        writer.write.assert_called_once_with(struct.pack("!H", len(full)) + full)


class PolicyMaintenanceThreadTests(unittest.IsolatedAsyncioTestCase):
    @staticmethod
    def make_resolver(policy_engine):
        resolver = Resolver.__new__(Resolver)
        resolver.policy_engine = policy_engine
        return resolver

    @staticmethod
    async def stop(task):
        task.cancel()
        try:
            await task
        except asyncio.CancelledError:
            pass

    async def test_calls_run_in_order_off_the_event_loop_thread(self):
        calls = []
        done = threading.Event()
        engine = Mock()
        for name in ("cleanup_expired_bypasses", "evaluate_policy_schedules",
                     "expire_emergency_lock_if_needed"):
            def record(name=name):
                calls.append((name, threading.get_ident()))
                if name == "expire_emergency_lock_if_needed":
                    done.set()
            getattr(engine, name).side_effect = record

        task = asyncio.create_task(self.make_resolver(engine).bypass_expiry_loop(interval=0.01))
        try:
            self.assertTrue(await asyncio.to_thread(done.wait, 2.0))
        finally:
            await self.stop(task)

        self.assertEqual([c[0] for c in calls[:3]], [
            "cleanup_expired_bypasses", "evaluate_policy_schedules",
            "expire_emergency_lock_if_needed",
        ])
        self.assertNotIn(threading.get_ident(), {c[1] for c in calls})

    async def test_loop_survives_an_error_and_runs_again(self):
        second_run = threading.Event()
        engine = Mock()
        attempts = []

        def flaky():
            attempts.append(1)
            if len(attempts) == 1:
                raise sqlite3.OperationalError("database is locked")
            second_run.set()

        engine.cleanup_expired_bypasses.side_effect = flaky
        task = asyncio.create_task(self.make_resolver(engine).bypass_expiry_loop(interval=0.01))
        try:
            self.assertTrue(await asyncio.to_thread(second_run.wait, 2.0))
        finally:
            await self.stop(task)

    async def test_locked_shield_db_does_not_freeze_event_loop(self):
        with tempfile.TemporaryDirectory() as tmp:
            shield = str(Path(tmp) / "shield.db")
            engine = PolicyEngine(
                guards=Mock(), blocklist_manager=Mock(),
                cache_db_path=str(Path(tmp) / "cache.db"), shield_db_path=shield
            )
            engine.evaluate_policy_schedules()  # create tables before locking
            finished = threading.Event()
            real_expire = engine.expire_emergency_lock_if_needed

            def expire_then_signal():
                try:
                    return real_expire()
                finally:
                    finished.set()

            engine.expire_emergency_lock_if_needed = expire_then_signal

            with closing(sqlite3.connect(shield)) as blocker:
                blocker.execute("BEGIN IMMEDIATE")
                task = asyncio.create_task(
                    self.make_resolver(engine).bypass_expiry_loop(interval=0.01)
                )
                try:
                    largest_gap = 0.0
                    last = start = time.monotonic()
                    while time.monotonic() - start < 1.0:
                        await asyncio.sleep(0.02)
                        now = time.monotonic()
                        largest_gap = max(largest_gap, now - last)
                        last = now
                    self.assertFalse(finished.is_set(), "maintenance should still be waiting")
                    blocker.rollback()
                    self.assertTrue(await asyncio.to_thread(finished.wait, 10.0))
                finally:
                    if blocker.in_transaction:
                        blocker.rollback()
                    await self.stop(task)

            self.assertLess(largest_gap, 0.5)


if __name__ == "__main__":
    unittest.main()
