"""Device pauses and locks follow the device, not whichever device holds its old IP address."""
import sqlite3
import tempfile
import threading
import time
import unittest
from contextlib import closing
from pathlib import Path

from core.clients import ClientManager
from core.policy_engine import PolicyEngine

OLD = "ae:00:00:00:00:01"
NEW = "c8:00:00:00:00:02"
IP = "192.168.1.16"
OTHER_IP = "fd00::16"
LATER_IP = "192.168.1.30"


class OverrideFollowsDeviceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        # Cleanups run last-in first-out: let background saves finish before deleting.
        self.addCleanup(self.wait_for_saves)
        self.earlier_threads = set(threading.enumerate())
        self.start()

    def start(self):
        root = Path(self.tmp.name)
        self.shield = str(root / "shield.db")
        self.manager = ClientManager(db_path=str(root / "cache.db"), shield_db_path=self.shield)
        self.engine = PolicyEngine(guards=None, blocklist_manager=None, client_manager=self.manager,
                                   cache_db_path=str(root / "cache.db"), shield_db_path=self.shield)
        self.engine.load_temporary_bypasses_from_shield_db()

    def wait_for_saves(self):
        self.flush()
        for thread in threading.enumerate():
            # Client saves are one-shot; the override writer runs for the life of the process.
            if thread not in self.earlier_threads and "_bypass_db_worker" not in thread.name:
                thread.join(timeout=5)

    def flush(self):
        done = threading.Event()
        self.engine._enqueue_bypass_db_op(done.set)
        self.assertTrue(done.wait(10))

    def add_device(self, mac, *ips):
        cm = self.manager
        with cm._lock:
            if mac not in cm.by_mac:
                now = time.time()
                cm.by_mac[mac] = {"mac_address": mac, "last_ip": "", "auto_hostname": "", "custom_name": "",
                                  "first_seen": now, "last_seen": now}
                cm.member_groups[mac] = {cm.all_group_id}
            for ip in ips:
                cm._register_ip_for_mac_locked(mac, ip)
                cm.by_mac[mac]["last_ip"] = ip

    def lock(self, ip, kind="block_all"):
        ok, result = self.engine.create_temporary_bypass(client_ip=ip, duration="permanent", override_type=kind)
        self.assertTrue(ok, result)

    def applies(self, ip, kind="block_all"):
        return self.engine.check_active_override(ip, {1}, kind) is not None

    def test_lock_and_pause_stay_with_the_old_device(self):
        for kind in ("block_all", "bypass"):
            with self.subTest(kind=kind):
                self.engine.active_bypasses = []
                self.add_device(OLD, OTHER_IP, IP)
                self.lock(IP, kind)
                self.add_device(NEW, IP)
                self.assertFalse(self.applies(IP, kind))
                self.assertTrue(self.applies(OTHER_IP, kind))
                _, bypass, block_all = self.engine._classify_active_overrides_fast(IP, {1})
                self.assertIsNone(bypass or block_all)
                shown = self.engine.get_active_bypasses()[0]
                self.assertEqual((shown["client_ip"], shown["client_ips"]), (OTHER_IP, [OTHER_IP]))

    def test_lock_returns_when_the_device_gets_a_new_address(self):
        self.add_device(OLD, IP)
        self.lock(IP)
        self.add_device(NEW, IP)
        self.assertFalse(self.applies(IP))
        shown = self.engine.get_active_bypasses()[0]
        self.assertEqual((shown["client_ip"], shown["client_ips"], shown["canonical_key"]), ("", [], ""))
        self.add_device(OLD, LATER_IP)
        self.assertTrue(self.applies(LATER_IP))

    def test_new_device_can_be_locked_without_replacing_the_old_lock(self):
        self.add_device(OLD, IP)
        self.lock(IP)
        self.add_device(NEW, IP)
        self.lock(IP)
        self.add_device(OLD, LATER_IP)
        self.assertTrue(self.applies(IP))
        self.assertTrue(self.applies(LATER_IP))
        self.flush()
        self.start()
        self.assertEqual(len(self.engine.get_active_bypasses()), 2)

    def test_lock_stays_with_the_old_device_after_restart(self):
        self.add_device(OLD, IP)
        self.lock(IP)
        self.add_device(NEW, IP)
        self.add_device(OLD, LATER_IP)
        with self.manager._lock:
            records = [dict(rec) for rec in self.manager.by_mac.values()]
        self.manager._persist_records_batch(records)
        self.wait_for_saves()
        self.start()
        self.assertFalse(self.applies(IP))
        self.assertTrue(self.applies(LATER_IP))

    def test_forgetting_the_new_device_keeps_the_old_lock(self):
        self.add_device(OLD, IP)
        self.lock(IP)
        self.add_device(NEW, IP)
        self.add_device(OLD, LATER_IP)
        self.assertEqual(self.engine.purge_client_overrides([IP], [NEW, IP]), 0)
        self.assertTrue(self.applies(LATER_IP))
        self.assertEqual(self.engine.purge_client_overrides([LATER_IP], [OLD]), 1)
        self.assertFalse(self.applies(LATER_IP))

    def test_lock_saved_by_an_older_version_is_tied_to_the_current_holder(self):
        self.add_device(OLD, IP)
        self.lock(IP)
        self.flush()
        with closing(sqlite3.connect(self.shield)) as conn:
            with conn:
                conn.execute("UPDATE temporary_bypasses SET client_macs = ''")
        self.engine.load_temporary_bypasses_from_shield_db()
        self.add_device(NEW, IP)
        self.assertFalse(self.applies(IP))
        self.flush()
        with closing(sqlite3.connect(self.shield)) as conn:
            self.assertEqual(conn.execute("SELECT client_macs FROM temporary_bypasses").fetchone()[0], OLD)

    def test_unidentified_device_is_still_locked_by_address(self):
        self.lock(IP)
        self.assertTrue(self.applies(IP))


if __name__ == "__main__":
    unittest.main()
