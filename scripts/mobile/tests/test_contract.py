import time
import unittest

import coordinator as c


BAD_KEYS = {'d1', 'd2', 'x'}


class Contract(unittest.TestCase):
    def test_multi_round_contract(self):
        hosts = {
            'h0': ('Exit 0', 'normal'),
            'h1': ('Exit 1', 'normal'),
            'h2': ('Exit 2', 'normal'),
            'hs': ('Exit Shared', 'normal'),
            'h4': ('Exit New', 'normal'),
            'solo': ('Exit Solo', 'normal'),
            'd1': ('Drain Occupied', 'drain'),
            'd2': ('Drain Free', 'drain'),
            'x': ('Denied replacement', 'deny'),
        }
        names = {key: label for key, (label, _) in hosts.items()}
        e0, e1, e2 = c.ENTRIES
        self.assertEqual(len(c.ENTRIES), 3)

        def make(good, current, active, previous=None):
            now = int(time.time())
            return {
                entry: {
                    'at': now,
                    'current': {'a': current.get(entry)},
                    'busy': ['a'] if active and current.get(entry) else [],
                    'live': ['a'] if active and current.get(entry) else [],
                    'good': list(good[entry]),
                    'names': names,
                    'policy': previous[entry] if previous else None,
                    'mature': list(good[entry]),
                }
                for entry in c.ENTRIES
            }

        def allow(policy, entry):
            return list((policy[entry].get('allow') or {}).get('a', []))

        def drain(policy, entry):
            return dict(policy[entry].get('drain') or {})

        def check(policy, good, expected_union):
            self.assertEqual(set(policy), set(c.ENTRIES))
            flat = []
            for entry in c.ENTRIES:
                choices = allow(policy, entry)
                self.assertEqual(len(choices), len(set(choices)))
                self.assertTrue(set(choices) <= set(good[entry]))
                self.assertNotIn('direct', choices)
                self.assertFalse(set(choices) & BAD_KEYS)
                flat.extend(choices)
            self.assertEqual(len(flat), len(set(flat)))
            self.assertEqual(set(flat), expected_union)

        # Round 1: occupied healthy drain is retained once; asymmetric paths
        # are all usable, including a reserve shared between e0 and e1.
        good1 = {
            e0: ['h0', 'hs', 'd1', 'd2', 'x'],
            e1: ['h1', 'hs', 'd2', 'x'],
            e2: ['h2', 'd2', 'x'],
        }
        snap = make(good1, {e0: 'd1', e1: None, e2: None}, True)
        p1 = c.propose(snap, hosts)
        check(p1, good1, {'h0', 'h1', 'h2', 'hs'})
        self.assertTrue(all(allow(p1, entry) for entry in c.ENTRIES))
        self.assertEqual(drain(p1, e0), {'a': 'd1'})
        for entry in (e1, e2):
            self.assertFalse(drain(p1, entry))

        # Round 2: e0 loses its only private path. Active healthy paths on e1/e2
        # stay untouched and the occupied drain remains until the account rests.
        good2 = {
            e0: ['hs', 'd1', 'd2', 'x'],
            e1: list(good1[e1]),
            e2: list(good1[e2]),
        }
        current2 = {
            e0: 'd1',
            e1: (allow(p1, e1) or [None])[0],
            e2: (allow(p1, e2) or [None])[0],
        }
        snap = make(good2, current2, True, p1)
        p2 = c.propose(snap, hosts)
        check(p2, good2, {'h1', 'h2', 'hs'})
        for entry in (e1, e2):
            # A spare may move to the entrance that just lost its primary.
            self.assertEqual(allow(p2, entry)[0], current2[entry])
        self.assertEqual(drain(p2, e0), {'a': 'd1'})
        for entry in (e1, e2):
            self.assertFalse(drain(p2, entry))

        # Round 3: at rest the drain is revoked and a changed asymmetric set is
        # maximized. The old drain key is healthy but must not become a route.
        good3 = {
            e0: ['h1', 'hs', 'd1', 'd2', 'x'],
            e1: ['h1', 'h2', 'h4', 'd2', 'x'],
            e2: ['h2', 'h4', 'd2', 'x'],
        }
        current3 = {
            e0: 'd1',
            e1: (allow(p2, e1) or [None])[0],
            e2: (allow(p2, e2) or [None])[0],
        }
        snap = make(good3, current3, False, p2)
        p3 = c.propose(snap, hosts)
        check(p3, good3, {'h1', 'h2', 'h4', 'hs'})
        for entry in c.ENTRIES:
            self.assertTrue(allow(p3, entry))
            self.assertFalse(drain(p3, entry))

        # Round 4: only one distinct normal exit remains. Entries without an
        # exit get empty lists; no duplicate, sentinel or drain fallback appears.
        good4 = {
            e0: ['solo', 'd2', 'x'],
            e1: ['d2', 'x'],
            e2: ['d2', 'x'],
        }
        current4 = {
            entry: (allow(p3, entry) or [None])[0] for entry in c.ENTRIES
        }
        snap = make(good4, current4, False, p3)
        p4 = c.propose(snap, hosts)
        check(p4, good4, {'solo'})
        self.assertEqual(allow(p4, e0), ['solo'])
        self.assertEqual(allow(p4, e1), [])
        self.assertEqual(allow(p4, e2), [])
        for entry in c.ENTRIES:
            self.assertFalse(drain(p4, entry))


if __name__ == '__main__':
    unittest.main()
