#!/usr/bin/env python3
import gzip
import os
import shutil
import signal
import sqlite3
import subprocess
import tempfile
import time
import unittest
from pathlib import Path

SCRIPT = Path(__file__).parents[1] / "vpnctl-geoip-fetch-via-node.sh"


@unittest.skipUnless(shutil.which("sqlite3") and shutil.which("bash"), "requires sqlite3 and bash")
class GeoipFetchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.script = self.root / "fetch.sh"
        self.script.write_text(SCRIPT.read_text()
                               .replace("MAX_GZ_BYTES=$((128 * 1024 * 1024))", "MAX_GZ_BYTES=8192")
                               .replace("MAX_MMDB_BYTES=$((512 * 1024 * 1024))", "MAX_MMDB_BYTES=1200000"))
        self.db = sqlite3.connect(self.root / "inv.db")
        self.addCleanup(self.db.close)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA wal_autocheckpoint=0")
        self.db.execute("CREATE TABLE servers (id TEXT, ssh_user TEXT, address TEXT, ssh_port INTEGER, jump_via TEXT)")
        self.db.execute("CREATE TABLE server_secrets (server_id TEXT, key TEXT, value TEXT)")
        self.db.commit()
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        self.db.execute("INSERT INTO servers VALUES ('node', 'root', '203.0.113.10', 22, NULL)")
        self.db.commit()
        self.mmdb = b"x" * 1_100_000 + b"MaxMind.com"
        (self.root / "fixture.gz").write_bytes(gzip.compress(self.mmdb))
        (self.root / "ready").mkdir()
        ssh = self.root / "ssh"
        ssh.write_text(
            '#!/bin/bash\nset -eu\n'
            'echo "$*" >> "$TEST_ROOT/ssh.log"\n'
            'if [ "${TEST_BLOCK:-0}" = 1 ]; then\n'
            '  touch "$TEST_ROOT/ready/$PPID"\n'
            '  for ((i=0; i<500; i++)); do\n'
            '    [ ! -e "$TEST_ROOT/release" ] || break\n'
            '    sleep 0.01\n'
            '  done\n'
            '  [ -e "$TEST_ROOT/release" ] || exit 1\n'
            'fi\n'
            'cat "$TEST_ROOT/fixture.gz"\n'
        )
        ssh.chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.root) + os.pathsep + os.environ["PATH"],
                        TEST_ROOT=str(self.root), VPNCTLD_INV_DB=str(self.root / "inv.db"),
                        VPNCTLD_GEOIP_DIR=str(self.root / "geoip"))

    def test_live_wal_server_is_visible_to_node_selection(self):
        # In sort order the paused node would otherwise be tried first.
        self.db.execute("INSERT INTO servers VALUES ('archived', 'root', '203.0.113.9', 22, NULL)")
        self.db.execute("INSERT INTO server_secrets VALUES ('archived', 'ops.maintenance_paused', '1')")
        self.db.commit()
        result = subprocess.run(["bash", str(self.script)], env=self.env, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        calls = (self.root / "ssh.log").read_text()
        self.assertNotIn("root@203.0.113.9", calls)
        self.assertIn("root@203.0.113.10", calls)
        self.assertEqual((self.root / "geoip/GeoLite2-City.mmdb").read_bytes(), self.mmdb)

    def test_concurrent_updaters_use_distinct_partial_files(self):
        env = dict(self.env, TEST_BLOCK="1")
        children = [subprocess.Popen(["bash", str(self.script)], env=env,
                                    stdout=subprocess.PIPE, stderr=subprocess.PIPE) for _ in range(2)]
        try:
            deadline = time.monotonic() + 5
            while len(list((self.root / "ready").iterdir())) < 2 and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertEqual(len(list((self.root / "ready").iterdir())), 2)
            self.assertEqual(len(list((self.root / "geoip").glob("*.partial.gz"))), 2)
        finally:
            (self.root / "release").touch()
            results = [child.communicate(timeout=15) for child in children]
        for child, (_, stderr) in zip(children, results):
            self.assertEqual(child.returncode, 0, stderr.decode())
        for name in ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"]:
            self.assertEqual((self.root / "geoip" / name).read_bytes(), self.mmdb)
        self.assertFalse(list((self.root / "geoip").glob("*.partial*")))

    def assert_rejected_without_replacing_databases(self):
        geoip = self.root / "geoip"
        geoip.mkdir()
        names = ["GeoLite2-City.mmdb", "GeoLite2-ASN.mmdb"]
        for name in names:
            (geoip / name).write_bytes(b"previous database")
        result = subprocess.run(["bash", str(self.script)], env=self.env, capture_output=True, timeout=15)
        self.assertNotEqual(result.returncode, 0)
        for name in names:
            self.assertEqual((geoip / name).read_bytes(), b"previous database")
        self.assertFalse(list(geoip.glob("*.partial*")))

    def test_oversized_download_is_rejected_and_cleaned(self):
        (self.root / "fixture.gz").write_bytes(gzip.compress(os.urandom(32000) + self.mmdb))
        self.assert_rejected_without_replacing_databases()

    def test_decompression_bomb_is_rejected_and_cleaned(self):
        (self.root / "fixture.gz").write_bytes(gzip.compress(b"x" * 1_300_000 + b"MaxMind.com"))
        self.assert_rejected_without_replacing_databases()

    def test_local_deadline_stops_a_blocked_node_and_cleans_partials(self):
        env = dict(self.env, TEST_BLOCK="1", VPNCTLD_GEOIP_DEADLINE_SECS="1")
        result = subprocess.run(["bash", str(self.script)], env=env, capture_output=True, timeout=8)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(list((self.root / "geoip").glob("*.partial*")))

    def test_termination_cleans_partial_files(self):
        child = subprocess.Popen(["bash", str(self.script)], env=dict(self.env, TEST_BLOCK="1"),
                                 stdout=subprocess.PIPE, stderr=subprocess.PIPE, start_new_session=True)
        try:
            deadline = time.monotonic() + 5
            while not list((self.root / "ready").iterdir()) and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(list((self.root / "geoip").glob("*.partial.gz")))
            os.killpg(child.pid, signal.SIGTERM)
            child.communicate(timeout=5)
            self.assertNotEqual(child.returncode, 0)
            self.assertFalse(list((self.root / "geoip").glob("*.partial*")))
        finally:
            if child.poll() is None:
                os.killpg(child.pid, signal.SIGKILL)
                child.communicate(timeout=5)


if __name__ == "__main__":
    unittest.main()
