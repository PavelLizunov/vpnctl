"""The publisher must renew without disconnects and fail closed at cutovers."""
import copy
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch, call
from test_monitor import n, candidate


class RefreshTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        for key in ('POOL','LOCK','STATUS'):
            p = patch.object(n,key,Path(tmp.name)/key)
            p.start()
            self.addCleanup(p.stop)
        n.LOCK.touch()
        self.items=[candidate(i,'server-%d'%i) for i in range(2)]
        self.before={'received_at':int(time.time())-110,'exits':self.items}
        n.atomic(n.POOL,self.before)

    def test_regular_renewal_never_reloads_or_reassigns(self):
        with patch.object(n,'active_for',return_value={'slot':'tag'}),patch.object(n.grp,'getgrnam') as group,patch.object(n,'block_all') as block,patch.object(n,'load_runtime') as reload,patch.object(n,'check') as check:
            group.return_value.gr_gid=None
            n.apply(copy.deepcopy(self.items))
            after=n.read(n.POOL)
            self.assertEqual(self.items,after['exits'])
            self.assertGreater(after['received_at'],self.before['received_at'])
            block.assert_not_called()
            reload.assert_not_called()
            check.assert_not_called()

    def test_no_reenable_after_membership_removed(self):
        with patch.object(n,'active_for',side_effect=n.GenerationMismatch()),patch.object(n.grp,'getgrnam') as group,patch.object(n,'block_all') as block,patch.object(n,'load_runtime',side_effect=n.GenerationMismatch()) as reload,patch.object(n,'check'):
            group.return_value.gr_gid=None
            with self.assertRaises(n.GenerationMismatch):
                n.apply(self.items[:1])
            block.assert_called_once()
            self.assertEqual(n.read(n.POOL)['exits'],self.items[:1])
            self.assertEqual(reload.call_count,2)

    def test_additive_load_failure_restores_confirmed_subset(self):
        with patch.object(n,'active_for',side_effect=n.GenerationMismatch()),patch.object(n.grp,'getgrnam') as group,patch.object(n,'block_all'),patch.object(n,'load_runtime',side_effect=[n.GenerationMismatch(),n.GenerationMismatch(),None]) as reload,patch.object(n,'check'):
            group.return_value.gr_gid=None
            with self.assertRaises(n.GenerationMismatch):
                n.apply(self.items+[candidate(3,'extra')])
            self.assertEqual(n.read(n.POOL),self.before)
            self.assertEqual(reload.call_args,call(self.items,'restart'))

    def test_cannot_confirm_block_aborts_before_change(self):
        with patch.object(n,'active_for',side_effect=n.GenerationMismatch()),patch.object(n.grp,'getgrnam'),patch.object(n,'block_all',side_effect=TimeoutError()),patch.object(n,'load_runtime') as reload,patch.object(n,'check'):
            with self.assertRaises(TimeoutError):
                n.apply(self.items[:1])
            self.assertEqual(n.read(n.POOL),self.before)
            reload.assert_not_called()

    def test_post_write_readback_is_required(self):
        with patch.object(n.OPENER,'open') as op,patch.object(n,'selectors',return_value={'slot':'wrong'}):
            op.return_value.__enter__.return_value.status=204
            with self.assertRaises(n.GenerationMismatch):
                n.switch({'slot':'old'},{'slot':'good'})
            self.assertEqual(op.call_count,1)

    def test_controller_cannot_inject_arbitrary_selector_in_url(self):
        with patch.object(n,'get_json',return_value={'proxies':{n.SELECTOR+'-../all':{'now':'x'}}}):
            with self.assertRaises(n.GenerationMismatch):
                n.block_all()

    def test_block_hook_falls_back_to_blocked_reload(self):
        with patch.object(n,'block_all',side_effect=TimeoutError()),patch.object(n.time,'sleep'),patch.object(n.subprocess,'run') as cmd:
            cmd.return_value.returncode=0
            n.block()
            self.assertEqual(cmd.call_count,2)
            self.assertIn('restart',cmd.call_args.args[0])

    def test_new_generation_during_probe_does_not_assign_old_choices(self):
        state={'slot':self.items[0]['outbound']['tag']}
        with patch.object(n,'active_for',return_value=state),patch.object(n,'switch') as update:
            n.atomic(n.POOL,dict(self.before,exits=self.items[:1]))
            self.assertFalse(n.gate_failed(self.items,state['slot']))
            update.assert_not_called()
