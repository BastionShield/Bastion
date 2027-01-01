"""An IP address that moves to another device must not carry the old device's service blocks."""
import tempfile
import threading
import time
import unittest
from pathlib import Path

from core.clients import ClientManager

OLD = "ae:00:00:00:00:01"
NEW = "c8:00:00:00:00:02"
IP = "192.168.1.16"
OTHER_IP = "fd00::16"


class IPReassignmentTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Cleanups run last-in first-out: let background saves finish before deleting.
        self.addCleanup(self.wait_for_saves)
        self.earlier_threads = set(threading.enumerate())
        self.manager = self.load()

    def wait_for_saves(self):
        for thread in threading.enumerate():
            if thread not in self.earlier_threads:
                thread.join(timeout=5)

    def load(self):
        root = Path(self.tmp.name)
        return ClientManager(db_path=str(root / "cache.db"), shield_db_path=str(root / "shield.db"))

    def add_device(self, mac, last_seen, *ips):
        cm = self.manager
        with cm._lock:
            rec = {"mac_address": mac, "last_ip": "", "auto_hostname": "", "custom_name": "",
                   "first_seen": last_seen, "last_seen": last_seen}
            cm.by_mac[mac] = rec
            cm.member_groups[mac] = {cm.all_group_id}
            for ip in ips:
                cm._register_ip_for_mac_locked(mac, ip)

    def move_ip_to_new_device(self):
        with self.manager._lock:
            self.add_device(NEW, time.time())
            self.manager._register_ip_for_mac_locked(NEW, IP)

    def blocked(self, ip):
        return self.manager.match_blocked_service("facebook.com", ip, {self.manager.all_group_id})[0]

    def assert_only_old_device_is_blocked(self):
        entries = self.manager.get_ip_client_map()
        self.assertIsNone(self.blocked(IP))
        self.assertEqual(entries[IP]["mac_address"], NEW)
        self.assertEqual(entries[IP]["effective_blocked_service_ids"], [])
        self.assertEqual(self.blocked(OTHER_IP), "Facebook")
        self.assertNotIn(IP, entries[OTHER_IP]["ips"])
        self.assertNotEqual(entries[OTHER_IP]["canonical_key"], entries[IP]["canonical_key"])

    def test_scheduled_block_stays_with_the_old_device(self):
        self.add_device(OLD, time.time() - 1000, IP, OTHER_IP)
        self.manager.set_timed_service_overlays({}, {OLD: {"facebook": True}})
        self.assertEqual(self.blocked(IP), "Facebook")

        self.move_ip_to_new_device()

        self.assert_only_old_device_is_blocked()

    def test_client_service_block_stays_with_the_old_device(self):
        self.add_device(OLD, time.time() - 1000, IP, OTHER_IP)
        result = self.manager.update_client_services(OLD, blocked_service_ids=["facebook"])
        self.assertTrue(result[0], result[1])

        self.move_ip_to_new_device()

        self.assert_only_old_device_is_blocked()

    def test_released_address_is_not_restored_after_a_restart(self):
        now = time.time()
        self.add_device(OLD, now - 1000, IP)
        with self.manager._lock:
            self.manager._persist_records_batch([dict(self.manager.by_mac[OLD])])
        self.move_ip_to_new_device()
        self.wait_for_saves()
        # The old device is later seen again, without having taken the address back.
        with self.manager._lock:
            self.manager.by_mac[OLD]["last_seen"] = now + 100
            self.manager._persist_records_batch(
                [dict(self.manager.by_mac[OLD]), dict(self.manager.by_mac[NEW])])

        self.manager = self.load()

        self.assertEqual(self.manager.by_ip[IP], NEW)
        self.assertEqual(self.manager.by_mac[OLD]["last_ip"], "")

    def test_reload_gives_a_shared_saved_address_to_the_latest_device(self):
        now = time.time()
        with self.manager._get_conn() as conn:
            conn.executemany(
                "INSERT INTO clients (mac_address, last_ip, auto_hostname, custom_name, first_seen, last_seen) "
                "VALUES (?, ?, '', '', ?, ?)",
                [(OLD, IP, now - 2000, now - 1000), (NEW, IP, now - 500, now)],
            )
        conn.close()
        self.manager = self.load()
        self.manager.set_timed_service_overlays({}, {OLD: {"facebook": True}})

        self.assertIsNone(self.blocked(IP))
        self.assertEqual(self.manager.by_mac[OLD]["last_ip"], "")
        self.assertEqual(self.manager.by_mac[OLD]["ips"], [])


if __name__ == "__main__":
    unittest.main()
