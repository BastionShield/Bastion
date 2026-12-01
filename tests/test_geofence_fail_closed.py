import io
import json
import shutil
import tempfile
import unittest
from unittest.mock import patch

import dns.message
import dns.rcode
import dns.rrset

from bastion import Bastion
from core.upstream_client import UpstreamClient

CLIENT = "192.168.1.50"
PUBLIC_RESOLVER = "45.45.45.45"  # not in the built-in registry, so its country is unknown
BLOCKED_DE = {
    "upstream_presets": ["cloudflare"],
    "custom_upstreams": "",
    "geo_lock_enabled": True,
    "allowed_country_code": "DE",
    "geo_strict_mode": True,
}


class GeofenceFailClosedTests(unittest.IsolatedAsyncioTestCase):
    def setUp(self):
        self.data_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        self.sent = []
        self.lookups = []
        self.lookup_country = None  # None means the country lookup fails

        async def fake_query(client, target, raw_wire, **kwargs):
            self.sent.append((target["host"], target["proto"]))
            query = dns.message.from_wire(raw_wire)
            reply = dns.message.make_response(query)
            reply.answer.append(
                dns.rrset.from_text(query.question[0].name, 60, "IN", "A", "10.0.0.1")
            )
            return reply.to_wire()

        def fake_urlopen(request, *args, **kwargs):
            self.lookups.append(getattr(request, "full_url", str(request)))
            if not self.lookup_country:
                raise OSError("network disabled in tests")
            return io.BytesIO(json.dumps({"country_code": self.lookup_country}).encode())

        for patcher in (
            patch.object(UpstreamClient, "query_single_target", fake_query),
            patch.object(UpstreamClient, "probe_primary_upstream_sync", lambda *a, **k: None),
            patch("core.policy_engine.urllib.request.urlopen", fake_urlopen),
            patch("core.policy_engine.socket.getaddrinfo", side_effect=OSError("network disabled")),
            patch("core.resolver.Resolver._schedule_background_geo_verification", lambda self: None),
        ):
            patcher.start()
            self.addCleanup(patcher.stop)
        self.resolver = self.start()

    def start(self):
        return Bastion(data_dir=self.data_dir, port=15353).resolver

    def start_with_stored_blocked_settings(self, **extra):
        """Settings an earlier build could save: the next start finds no allowed upstream."""
        settings = dict(self.resolver.dns_settings, **BLOCKED_DE)
        settings.update(extra)
        self.resolver._persist_dns_settings_to_shield_db(settings)
        self.resolver = self.start()

    async def ask(self, name, resolver=None):
        self.sent.clear()
        query = dns.message.make_query(name, "A")
        wire, _action, _label = await (resolver or self.resolver).resolve_wire_query(
            query.to_wire(), query, CLIENT
        )
        return dns.message.from_wire(wire).rcode()

    def save(self, **changes):
        return self.resolver.save_dns_settings(changes)

    def test_save_with_no_allowed_upstream_is_rejected_and_changes_nothing(self):
        for protocol in ("udp", "dot", "doh"):
            with self.subTest(protocol=protocol):
                self.assertTrue(self.save(upstream_protocol=protocol, upstream_presets=["cloudflare"])[0])
                before = dict(self.resolver.dns_settings)
                servers = list(self.resolver._upstream_servers)

                ok, message = self.save(**BLOCKED_DE, rate_limit_qps=50)

                self.assertFalse(ok)
                self.assertIn("Germany (DE)", message)
                self.assertEqual(self.resolver.dns_settings, before)
                self.assertEqual(self.resolver._upstream_servers, servers)
                self.assertEqual(self.start().dns_settings["geo_lock_enabled"], False)

    async def test_stored_blocked_settings_send_nothing_upstream(self):
        for protocol in ("udp", "dot", "doh"):
            for routing in ("failover", "parallel"):
                with self.subTest(protocol=protocol, routing=routing):
                    self.start_with_stored_blocked_settings(
                        upstream_protocol=protocol, routing_strategy=routing
                    )
                    self.assertEqual(self.resolver._upstream_targets, [])
                    self.assertEqual(await self.ask("blocked.example.org"), dns.rcode.SERVFAIL)
                    self.assertEqual(self.sent, [])

    async def test_later_country_result_stops_forwarding_and_failure_is_not_cached(self):
        self.lookup_country = "DE"
        self.assertTrue(self.save(**dict(BLOCKED_DE, upstream_presets=[], custom_upstreams=PUBLIC_RESOLVER))[0])
        self.assertEqual(await self.ask("first.example.org"), dns.rcode.NOERROR)

        engine = self.resolver.policy_engine
        engine.upstream_geo_cache[PUBLIC_RESOLVER]["country_code"] = "FR"
        self.resolver._compile_runtime_dns_settings_locked()
        self.assertEqual(await self.ask("second.example.org"), dns.rcode.SERVFAIL)
        self.assertEqual(self.sent, [])

        engine.upstream_geo_cache[PUBLIC_RESOLVER]["country_code"] = "DE"
        self.resolver._compile_runtime_dns_settings_locked()
        self.assertEqual(await self.ask("second.example.org"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [(PUBLIC_RESOLVER, "udp")])

    async def test_blocked_install_can_be_repaired_and_other_settings_still_save(self):
        self.start_with_stored_blocked_settings()
        self.assertTrue(self.save(rate_limit_qps=100)[0])
        self.assertTrue(self.save(**BLOCKED_DE)[0], "re-saving unchanged geofence settings")
        self.assertFalse(self.save(allowed_country_code="FR")[0])
        self.assertTrue(self.save(geo_lock_enabled=False)[0])
        self.assertEqual(await self.ask("repaired.example.org"), dns.rcode.NOERROR)

    async def test_local_resolver_is_allowed_for_any_country(self):
        ok, message = self.save(**dict(BLOCKED_DE, upstream_presets=[], custom_upstreams="192.168.1.2"))
        self.assertTrue(ok, message)
        self.assertEqual(await self.ask("local.example.org"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [("192.168.1.2", "udp")])
        self.assertEqual(self.lookups, [])

    async def test_new_upstream_is_located_before_the_save_is_judged(self):
        changes = dict(BLOCKED_DE, upstream_presets=[], custom_upstreams=PUBLIC_RESOLVER)
        self.lookup_country = "FR"
        self.assertFalse(self.save(**changes)[0])
        self.assertEqual(len(self.lookups), 1)

        # A separate install, so the first lookup is not cached.
        self.data_dir = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.data_dir, ignore_errors=True)
        self.resolver = self.start()
        self.lookup_country = "DE"
        ok, message = self.save(**changes)
        self.assertTrue(ok, message)
        self.assertEqual(await self.ask("located.example.org"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [(PUBLIC_RESOLVER, "udp")])

    async def test_unknown_country_follows_the_unverified_policy(self):
        changes = dict(BLOCKED_DE, upstream_presets=[], custom_upstreams=PUBLIC_RESOLVER)
        self.assertFalse(self.save(**changes)[0])
        ok, message = self.save(**dict(changes, geo_strict_mode=False))
        self.assertTrue(ok, message)
        self.assertEqual(await self.ask("unverified.example.org"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [(PUBLIC_RESOLVER, "udp")])

    async def test_united_states_fallback_keeps_the_selected_transport(self):
        ok, message = self.save(
            upstream_protocol="dot", upstream_presets=[], custom_upstreams=f"tls://{PUBLIC_RESOLVER}",
            geo_lock_enabled=True, allowed_country_code="US", geo_strict_mode=True,
        )
        self.assertTrue(ok, message)
        self.assertEqual(await self.ask("us.example.org"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [("1.1.1.1", "dot")])

    async def test_conditional_forwarding_still_works_while_blocked(self):
        self.start_with_stored_blocked_settings(
            conditional_enabled=True, conditional_router_ip="192.168.1.1", conditional_domain="lan"
        )
        self.assertEqual(await self.ask("printer.lan"), dns.rcode.NOERROR)
        self.assertEqual(self.sent, [("192.168.1.1", "udp")])
        self.assertEqual(await self.ask("public.example.org"), dns.rcode.SERVFAIL)
        self.assertEqual(self.sent, [])


if __name__ == "__main__":
    unittest.main()
