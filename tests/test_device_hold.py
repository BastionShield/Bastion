"""With "hold new devices" on, a device Bastion has not approved gets no DNS answers."""
import asyncio
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest.mock import AsyncMock, Mock

import dns.message
import dns.rcode

from core.clients import ClientManager
from core.policy_engine import PolicyEngine
from core.resolver import Resolver

KNOWN = "aa:00:00:00:00:01"
NEW = "c8:00:00:00:00:02"
KNOWN_IP = "192.168.1.16"
NEW_IP = "192.168.1.40"


class DeviceHoldTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Cleanups run last-in first-out: let background saves finish before deleting.
        self.addCleanup(self.wait_for_saves)
        self.earlier_threads = set(threading.enumerate())
        self.manager = self.load()
        self.add_device(KNOWN, KNOWN_IP)

    def wait_for_saves(self):
        for thread in threading.enumerate():
            if thread not in self.earlier_threads:
                thread.join(timeout=5)

    def load(self):
        root = Path(self.tmp.name)
        return ClientManager(db_path=str(root / "cache.db"), shield_db_path=str(root / "shield.db"))

    def add_device(self, mac, ip):
        cm = self.manager
        with cm._lock:
            now = time.time()
            rec = {"mac_address": mac, "last_ip": ip, "auto_hostname": "", "custom_name": "",
                   "first_seen": now, "last_seen": now}
            cm.by_mac[mac] = rec
            cm.member_groups[mac] = {cm.all_group_id}
            cm._register_ip_for_mac_locked(mac, ip)

    def status(self, ip):
        return self.manager.hold_status_for_ip(ip)

    def held_keys(self):
        return [d["key"] for d in self.manager.get_device_hold_state()["pending"]]

    def test_off_by_default(self):
        self.add_device(NEW, NEW_IP)
        self.assertFalse(self.manager.get_device_hold_state()["enabled"])
        self.assertIsNone(self.status(NEW_IP))
        self.assertIsNone(self.status("192.168.1.99"))

    def test_devices_known_when_turned_on_keep_working_and_new_ones_are_held(self):
        self.manager.set_hold_new_devices(True)
        self.assertIsNone(self.status(KNOWN_IP))
        self.add_device(NEW, NEW_IP)
        self.assertEqual(self.status(NEW_IP), "held")
        self.assertEqual(self.held_keys(), [NEW])

    def test_new_device_on_an_approved_devices_address_is_held(self):
        self.manager.set_hold_new_devices(True)
        self.add_device(NEW, KNOWN_IP)
        self.assertEqual(self.status(KNOWN_IP), "held")

    def test_approval_releases_the_device_and_survives_restart(self):
        self.manager.set_hold_new_devices(True)
        self.add_device(NEW, NEW_IP)
        self.assertTrue(self.manager.approve_device(NEW)[0])
        self.assertIsNone(self.status(NEW_IP))
        with self.manager._lock:
            records = [dict(rec) for rec in self.manager.by_mac.values()]
        self.manager._persist_records_batch(records)
        self.manager = self.load()
        self.assertTrue(self.manager.get_device_hold_state()["enabled"])
        self.assertIsNone(self.status(NEW_IP))
        self.assertIsNone(self.status(KNOWN_IP))

    def test_unknown_device_cannot_be_approved(self):
        self.assertFalse(self.manager.approve_device("11:22:33:44:55:66")[0])

    def test_unidentified_address_waits_and_can_be_approved_by_address(self):
        self.manager.set_hold_new_devices(True)
        self.manager.touch_client("10.9.0.5")
        self.assertEqual(self.status("10.9.0.5"), "unidentified")
        self.assertTrue(self.manager.approve_device("ip:10.9.0.5")[0])
        self.assertIsNone(self.status("10.9.0.5"))

    def test_appliance_loopback_and_gateway_are_never_held(self):
        self.manager.gateway_ip = "192.168.1.1"
        self.manager.set_hold_new_devices(True)
        for ip in ("127.0.0.1", "::1", "192.168.1.1", *self.manager._hold_exempt_ips):
            with self.subTest(ip=ip):
                self.assertIsNone(self.status(ip))

    def test_forgetting_a_dormant_device_removes_its_approval(self):
        self.manager.set_hold_new_devices(True)
        with self.manager._lock:
            self.manager.by_mac[KNOWN]["last_seen"] = time.time() - 30 * 86400
        self.manager.purge_dormant_clients()
        self.add_device(KNOWN, KNOWN_IP)
        self.assertEqual(self.status(KNOWN_IP), "held")

    def test_policy_blocks_held_and_refuses_unidentified(self):
        root = Path(self.tmp.name)
        engine = PolicyEngine(guards=None, blocklist_manager=None, client_manager=self.manager,
                              cache_db_path=str(root / "cache.db"), shield_db_path=str(root / "shield.db"))
        self.manager.set_hold_new_devices(True)
        self.add_device(NEW, NEW_IP)
        for ip, expected in ((NEW_IP, "sinkhole"), ("192.168.1.99", "refuse")):
            decision, action, category, _ = engine.evaluate_query_policy(
                ip, "example.com", "A", {1}, {1: "All"}, False, lambda _d: None)
            self.assertEqual((decision, action, category), (expected, "block_static", "New Device Hold"))


class RefusedAnswerTests(unittest.TestCase):
    def test_refuse_decision_is_answered_without_forwarding(self):
        resolver = Resolver.__new__(Resolver)
        resolver.client_manager = None
        resolver.policy_engine = Mock(
            is_emergency_lock_active=lambda: False,
            evaluate_query_policy=lambda **_: ("refuse", "block_static", "New Device Hold", "-"),
        )
        resolver.check_perimeter_source_ip = lambda *a, **k: True
        resolver._get_fast_flags = lambda now=None: (True, False)
        resolver._check_client_rate_limit = lambda ip, now=None: False
        resolver.get_ai_blocklist_group_ids = lambda: None
        resolver._get_cached_verdict_fast = None
        resolver._queue_log = Mock()
        resolver.forward_raw_upstream = AsyncMock()
        query = dns.message.make_query("example.com", "A")
        wire, _, _ = asyncio.run(resolver.resolve_wire_query(query.to_wire(), query, NEW_IP))
        self.assertEqual(dns.message.from_wire(wire).rcode(), dns.rcode.REFUSED)
        resolver.forward_raw_upstream.assert_not_called()


if __name__ == "__main__":
    unittest.main()
