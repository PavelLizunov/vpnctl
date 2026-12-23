"""Public labels never decide whether an exit can be reassigned."""
import sqlite3
import sys
import tempfile
import unittest
from contextlib import closing
from pathlib import Path
from unittest.mock import MagicMock, patch

import coordinator as c


class InventoryPolicy(unittest.TestCase):
    def test_policy_tracks_server_identity_and_replacement_state(self):
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'fixture.db'
            marker = Path(work) / 'prefer-europe'
            self.enterContext(patch.object(c, 'EUROPE_FIRST', marker))
            excluded = Path(work) / 'excluded.json'
            self.enterContext(patch.object(c, 'EXCLUDED', excluded))
            with closing(sqlite3.connect(path)) as db, patch.object(c, 'INV', path.as_uri() + '?mode=ro'):
                db.executescript("""
                    CREATE TABLE servers (
                        id TEXT PRIMARY KEY, display_name TEXT, address TEXT,
                        ssh_port INTEGER DEFAULT 22, trusted_host_fingerprint TEXT DEFAULT 'pinned',
                        suppressed_at INTEGER, client_detour_via TEXT, role TEXT DEFAULT 'vpn-exit'
                    );
                    CREATE TABLE serverscamp_auto_policies (server_id TEXT PRIMARY KEY, data TEXT);
                    CREATE TABLE serverscamp_replacements (server_id TEXT PRIMARY KEY, active INTEGER, held INTEGER);
                """)
                for index, name in enumerate(c.ENTRIES, 1):
                    db.execute('INSERT INTO servers(id, display_name, address) VALUES (?, ?, ?)',
                               (name, name.title() + ' Mobile', f'192.0.2.{index}'))
                db.execute("INSERT INTO servers(id, display_name, address) VALUES ('s', 'auto', '192.0.2.10')")
                db.commit()

                def expect(label, address, mode):
                    entries, hosts = c.inventory()
                    self.assertEqual(set(entries), set(c.ENTRIES))
                    self.assertEqual(hosts, {c.address_key(address): (label, mode)})

                expect('auto', '192.0.2.10', 'normal')
                reader = MagicMock()
                module = MagicMock()
                module.open_database.return_value.__enter__.return_value = reader
                self.enterContext(patch.dict(sys.modules, {'maxminddb': module}))
                marker.touch()
                reader.get.return_value = {'continent': {'code': 'EU'}}
                expect('auto', '192.0.2.10', 'preferred')
                reader.get.assert_called_once_with('192.0.2.10')
                excluded.write_text('["s"]')
                expect('auto', '192.0.2.10', 'deny')
                excluded.write_text('[]')
                for record in (None, {}, {'continent': {'code': 'NA'}}):
                    reader.get.return_value = record
                    expect('auto', '192.0.2.10', 'normal')
                module.open_database.side_effect = OSError()
                with self.assertRaises(OSError):
                    c.inventory()
                module.open_database.side_effect = None
                reader.get.return_value = {'continent': {'code': 'EU'}}
                db.execute("INSERT INTO serverscamp_auto_policies VALUES ('s', '{}')")
                db.execute("UPDATE servers SET address='192.0.2.11', display_name='New' WHERE id='s'")
                db.commit()
                expect('New', '192.0.2.11', 'drain')
                marker.unlink()
                excluded.write_text('["s"]')
                expect('New', '192.0.2.11', 'deny')
                db.execute("UPDATE servers SET address='192.0.2.12', display_name='Renamed' WHERE id='s'")
                db.commit()
                expect('Renamed', '192.0.2.12', 'deny')
                db.execute("UPDATE servers SET address='192.0.2.11', display_name='New' WHERE id='s'")
                db.commit()
                for bad in ('{', '{}', '[""]', '[null]', '[" s"]'):
                    excluded.write_text(bad)
                    with self.assertRaises(ValueError):
                        c.inventory()
                excluded.write_text('[]')
                expect('New', '192.0.2.11', 'drain')
                db.execute("INSERT INTO serverscamp_replacements VALUES ('s', 1, 1)")
                db.commit()
                expect('New', '192.0.2.11', 'deny')
                db.execute('UPDATE serverscamp_auto_policies SET data=NULL')
                db.execute('UPDATE serverscamp_replacements SET held=0')
                db.commit()
                expect('New', '192.0.2.11', 'deny')
                db.execute('UPDATE serverscamp_replacements SET active=0')
                db.commit()
                expect('New', '192.0.2.11', 'normal')
                excluded.write_text('["s"]')
                expect('New', '192.0.2.11', 'deny')
                excluded.write_text('["other"]')
                expect('New', '192.0.2.11', 'normal')
                db.execute("UPDATE servers SET trusted_host_fingerprint=NULL WHERE id='s'")
                db.commit()
                expect('New', '192.0.2.11', 'deny')
                db.execute("UPDATE servers SET trusted_host_fingerprint=NULL")
                db.commit()
                with self.assertRaisesRegex(ValueError, 'invalid entrance'):
                    c.inventory()
