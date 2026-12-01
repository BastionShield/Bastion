"""UDP reply validation and TCP/DoT stream pool behaviour, using loopback fake upstreams."""
import asyncio
import struct
import unittest

import dns.flags
import dns.message
import dns.rcode
import dns.rrset

from core.upstream_client import UpstreamClient

HOST = "127.0.0.1"


def make_answer(query, address="192.0.2.1"):
    reply = dns.message.make_response(query)
    reply.answer.append(dns.rrset.from_text(query.question[0].name, 60, "IN", "A", address))
    return reply


def reply_for_other_question(query, name=None, rdtype="A"):
    other = dns.message.make_query(name or query.question[0].name, rdtype)
    other.id = query.id
    return dns.message.make_response(other)


def questionless_reply(query, rcode):
    reply = dns.message.make_response(query)
    reply.question = []
    reply.set_rcode(rcode)
    return reply


class _ScriptedUDP(asyncio.DatagramProtocol):
    """Sends every datagram returned by `script(query)`, in order."""
    def __init__(self, script):
        self.script = script

    def connection_made(self, transport):
        self.transport = transport

    def datagram_received(self, data, addr):
        for reply in self.script(dns.message.from_wire(data)):
            self.transport.sendto(reply if isinstance(reply, bytes) else reply.to_wire(), addr)


class UDPReplyValidationTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = UpstreamClient()
        self.addAsyncCleanup(self.client.close)

    async def exchange(self, script, name="bank.example", timeout=0.5):
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: _ScriptedUDP(script), local_addr=(HOST, 0)
        )
        self.addCleanup(transport.close)
        port = transport.get_extra_info("sockname")[1]
        query = dns.message.make_query(name, "A")
        wire = await self.client.send_raw_udp_query(query.to_wire(), HOST, port, timeout=timeout)
        return dns.message.from_wire(wire)

    async def test_non_matching_replies_are_ignored_until_the_real_one_arrives(self):
        def script(q):
            not_a_response = dns.message.from_wire(q.to_wire())
            return [
                reply_for_other_question(q, name="unrelated.invalid"),
                reply_for_other_question(q, name="bank.example.invalid"),
                reply_for_other_question(q, rdtype="AAAA"),
                not_a_response,
                struct.pack("!H", q.id) + b"\x81\x80",  # truncated header
                make_answer(q, "192.0.2.99"),
            ]
        reply = await self.exchange(script)
        self.assertEqual(reply.answer[0][0].address, "192.0.2.99")
        self.assertEqual(self.client._udp_pending, {})

    async def test_only_non_matching_replies_time_out(self):
        with self.assertRaises(asyncio.TimeoutError):
            await self.exchange(lambda q: [reply_for_other_question(q, name="unrelated.invalid")], timeout=0.2)
        self.assertEqual(self.client._udp_pending, {})

    async def test_question_name_comparison_ignores_case(self):
        def script(q):
            upper = dns.message.make_query("BANK.EXAMPLE", "A")
            upper.id = q.id
            return [make_answer(upper)]
        self.assertEqual(len((await self.exchange(script)).answer), 1)

    async def test_root_question_is_supported(self):
        reply = await self.exchange(lambda q: [dns.message.make_response(q)], name=".")
        self.assertEqual(reply.question[0].name.to_text(), ".")

    async def test_error_replies_without_a_question_are_accepted(self):
        for rcode in (dns.rcode.FORMERR, dns.rcode.SERVFAIL, dns.rcode.NOTIMP, dns.rcode.REFUSED):
            reply = await self.exchange(lambda q: [questionless_reply(q, rcode)])
            self.assertEqual(reply.rcode(), rcode)

    async def test_cacheable_replies_without_a_question_are_ignored(self):
        for rcode in (dns.rcode.NOERROR, dns.rcode.NXDOMAIN):
            with self.assertRaises(asyncio.TimeoutError):
                await self.exchange(lambda q: [questionless_reply(q, rcode)], timeout=0.2)


class _TCPUpstream:
    """Fake DNS-over-TCP server. mode: 'ok', 'stall', or 'one_per_connection'."""
    def __init__(self, mode="ok"):
        self.mode = mode
        self.writers = []

    async def start(self):
        self.server = await asyncio.start_server(self._serve, HOST, 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def _serve(self, reader, writer):
        self.writers.append(writer)
        served = 0
        try:
            while True:
                length, = struct.unpack("!H", await reader.readexactly(2))
                query = dns.message.from_wire(await reader.readexactly(length))
                if self.mode == "stall":
                    continue
                if self.mode == "one_per_connection" and served:
                    break  # Looks idle and healthy until it is reused.
                served += 1
                await asyncio.sleep(0.05)
                wire = make_answer(query).to_wire()
                writer.write(struct.pack("!H", len(wire)) + wire)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    def close(self):
        self.server.close()
        for writer in self.writers:
            writer.close()


class StreamPoolTests(unittest.IsolatedAsyncioTestCase):
    async def asyncSetUp(self):
        self.client = UpstreamClient()
        self.addAsyncCleanup(self.client.close)
        self.query = dns.message.make_query("pool.example", "A").to_wire()

    async def upstream(self, mode="ok"):
        server = _TCPUpstream(mode)
        await server.start()
        self.addCleanup(server.close)
        return server

    def send(self, server, timeout=1.0):
        return self.client.send_raw_tcp_query(self.query, HOST, server.port, timeout=timeout)

    def pool(self):
        (pool,) = self.client._stream_pools.values()
        return pool

    async def test_stalled_upstream_never_leaves_queries_hung(self):
        server = await self.upstream("stall")
        tasks = [asyncio.create_task(self.send(server, timeout=0.2)) for _ in range(40)]
        done, pending = await asyncio.wait(tasks, timeout=5)
        for task in pending:
            task.cancel()
        self.assertEqual(len(pending), 0)
        self.assertTrue(all(isinstance(t.exception(), (TimeoutError, asyncio.TimeoutError)) for t in done))
        self.assertEqual((self.pool()["created"], len(self.pool()["writers"])), (0, 0))

        server.mode = "ok"  # The same pool must work once the upstream recovers.
        self.assertTrue(await self.send(server))

    async def test_freed_slot_wakes_a_waiter_without_waiting_for_its_timeout(self):
        self.client._stream_pool_max_per_target = 1
        server = await self.upstream("stall")
        holder = asyncio.create_task(self.send(server, timeout=5))
        await asyncio.sleep(0.1)
        waiter = asyncio.create_task(self.send(server, timeout=5))
        await asyncio.sleep(0.1)
        server.mode = "ok"
        loop = asyncio.get_running_loop()
        started = loop.time()
        holder.cancel()
        self.assertTrue(await asyncio.wait_for(waiter, 2))
        self.assertLess(loop.time() - started, 1.0)

    async def test_connect_failures_do_not_leak_slots(self):
        server = await self.upstream()
        server.close()
        await server.server.wait_closed()
        results = await asyncio.wait_for(
            asyncio.gather(*(self.send(server, timeout=0.5) for _ in range(30)), return_exceptions=True), 5
        )
        self.assertTrue(all(isinstance(r, Exception) for r in results))
        self.assertEqual(self.pool()["created"], 0)

    async def test_idle_connections_closed_by_upstream_are_replaced(self):
        server = await self.upstream()
        await asyncio.gather(*(self.send(server) for _ in range(6)))
        for writer in server.writers:
            writer.close()
        await asyncio.sleep(0.2)
        for _ in range(4):
            self.assertTrue(await self.send(server))
        self.assertEqual(self.pool()["created"], len(self.pool()["writers"]))

    async def _check_retry_opens_new_connection(self, parallel):
        server = await self.upstream("one_per_connection")
        await asyncio.gather(*(self.send(server) for _ in range(parallel)))
        self.assertEqual(len(server.writers), parallel)
        self.assertTrue(await self.send(server))
        self.assertEqual(len(server.writers), parallel + 1)
        self.assertLessEqual(self.pool()["created"], self.client._stream_pool_max_per_target)
        self.assertEqual(self.pool()["created"], len(self.pool()["writers"]))

    async def test_retry_skips_other_idle_connections(self):
        await self._check_retry_opens_new_connection(parallel=3)

    async def test_retry_opens_new_connection_when_pool_is_full(self):
        await self._check_retry_opens_new_connection(parallel=8)

    async def test_healthy_connections_are_reused_within_the_limit(self):
        server = await self.upstream()
        for _ in range(3):
            await asyncio.gather(*(self.send(server, timeout=2) for _ in range(20)))
        self.assertEqual(len(server.writers), self.client._stream_pool_max_per_target)

    async def test_stalled_primary_fails_over_under_load(self):
        primary = await self.upstream("stall")
        secondary = await self.upstream()
        targets = [
            {"proto": "udp", "host": HOST, "port": s.port, "label": label}
            for s, label in ((primary, "primary"), (secondary, "secondary"))
        ]
        original = self.client.send_raw_tcp_query

        async def short_timeout(wire, host, port=53, timeout=2.5):
            return await original(wire, host, port=port, timeout=0.3 if port == primary.port else 2.0)

        self.client.send_raw_tcp_query = short_timeout
        query = dns.message.make_query("failover.example", "A")
        replies = await asyncio.wait_for(asyncio.gather(*(
            self.client.forward_upstream_network(query.to_wire(), query, is_tcp=True, upstream_targets=targets)
            for _ in range(40)
        )), 8)
        self.assertEqual({dns.message.from_wire(r).rcode() for r in replies}, {dns.rcode.NOERROR})


if __name__ == "__main__":
    unittest.main()
