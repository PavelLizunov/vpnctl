"""Regression cases for the first coordinated handoff. No real service calls."""
import unittest
from unittest.mock import patch

import coordinator as c
import handoff as h


class Recovery(unittest.TestCase):
    def test_failed_monitor_can_be_rolled_back_but_not_upgraded(self):
        for state in ('inactive', 'failed'):
            def prop(key, service=h.unit):
                if service == 'sing-box':
                    return 'active'
                return {'User': 'sing-box', 'ActiveState': state, 'ExecStopPost': h.block,
                        'ExecStart': str(h.candidate) if h.over.exists() else h.previous+' monitor'}[key]

            with patch.object(h, 'prop', prop), patch.object(h, 'tmp') as tmp, patch.object(h, 'over') as over:
                tmp.exists.return_value = False
                over.exists.return_value = True
                h.preflight(True)
                over.exists.return_value = False
                with self.assertRaises(AssertionError):
                    h.preflight(False)

    def test_bootstrap_retains_activity_until_grace_expires(self):
        entries = dict.fromkeys(c.ENTRIES)
        now = [0]

        def sample(_, action):
            self.assertEqual(action, 'initial')
            t = now[0]
            live = {0: ['expired'], 60: ['recent']}.get(t, [])
            return {i: dict(mapping='m', pool=['p'], at=t, busy=live, live=live,
                            good=['p'] if t != 90 else []) for i in entries}

        with patch.object(c, 'inventory', return_value=(entries, {})), \
                patch.object(c, 'group_call', sample), patch.object(c, 'time') as clock:
            clock.monotonic.side_effect = clock.time.side_effect = lambda: now[0]
            clock.sleep.side_effect = lambda delay: now.__setitem__(0, now[0]+delay)
            rows = c.observe_bootstrap(entries, {})
        for row in rows.values():
            self.assertEqual(row['busy'], ['recent'])
            self.assertEqual(row['seen'], {'recent': 60})
            self.assertEqual(row['since'], {'p': 96})

    def test_sampling_gap_aborts_before_writing(self):
        with patch.object(c, 'group_call', return_value={}), patch.object(c, 'time') as clock:
            clock.monotonic.side_effect = [0, 31]
            with self.assertRaisesRegex(ValueError, 'sampling interrupted'):
                c.observe_bootstrap({}, {})
