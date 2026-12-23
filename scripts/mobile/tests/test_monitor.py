import copy
import importlib.util
import json
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('mobile', Path(__file__).resolve().parents[1] / 'current/kate-node.py')
n = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n)


def candidate(i, name):
    return {'name': name, 'expected_ips': ['1.1.1.1'], 'outbound': {
        'type': 'vless', 'tag': 'kate-' + format(i, '024x'), 'server': 'egress.example.test', 'server_port': 443}}


def base(names):
    return {
        'experimental': {'cache_file': {'enabled': True}, 'clash_api': {'external_controller': '127.0.0.1:9090', 'store_selected': True}},
        'inbounds': [{'type': 'vless', 'tag': n.INBOUND, 'listen_port': 19003, 'users': [{'name': name} for name in names], 'tls': {}}],
        'route': {'rules': [{'action': 'sniff', 'inbound': [n.INBOUND]}, {'ip_is_private': True, 'action': 'reject'}]},
        'outbounds': [{'tag': 'direct', 'type': 'direct'}]}


class MonitorTest(unittest.TestCase):
    def setUp(self):
        self.items = [candidate(i, 'East' if i < 2 else 'North') for i in range(3)]
        self.tags = [x['outbound']['tag'] for x in self.items]
        self.slots = list(n.slot_map(['profile-%d' % i for i in range(8)]).values())
        self.state = dict.fromkeys(self.slots,n.BLOCK)
        self.live = set()
        self.pool = {'exits': self.items, 'received_at': int(time.time())}
        self.ok = {tag:True for tag in self.tags}
        self.service = n.Monitor()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        for key in ['STATUS','POOL','LEGACY','LOCK']:
            p = patch.object(n,key,Path(self.tmp.name)/key)
            p.start()
            self.addCleanup(p.stop)
        n.LOCK.touch()
        n.atomic(n.POOL,self.pool)
        n.atomic(n.LEGACY, {'probe_auth': {}})
        def update(old,new,exits=None):
            self.assertEqual(self.state,old)
            self.state = new.copy()
        for key,fn in {
            'active_for': lambda exits: self.state.copy(),
            'selectors': lambda exits=None: self.state.copy(),
            'switch': update,
            'connected': lambda slots:self.live,
            'parallel_checks': lambda rows,auth: [(r,self.ok[r['outbound']['tag']]) for r in rows],
        }.items():
            p=patch.object(n,key,fn)
            p.start()
            self.addCleanup(p.stop)

    def test_exact_grants_and_no_default_direct(self):
        config = n.render(base(['alice','bob']), self.items, {'probe_auth':{}})
        managed = [r for r in config['route']['rules'] if r.get('inbound') == [n.INBOUND]]
        self.assertEqual([r['action'] for r in managed], ['sniff','route','route','reject'])
        self.assertEqual({r['auth_user'][0] for r in managed[1:3]}, {'alice','bob'})
        keys = {o['tag'] for o in config['outbounds'] if o['type']=='selector'}
        self.assertEqual(keys, {r['outbound'] for r in managed[1:3]})
        self.assertEqual(len(keys),2)
        self.assertNotIn('cache_file',config['experimental'])
        self.assertNotIn('store_selected',config['experimental']['clash_api'])
        for o in config['outbounds']:
            if o['type']=='selector':
                self.assertEqual(o['default'],n.BLOCK)
                self.assertEqual(set(o['outbounds']),set(self.tags)|{n.BLOCK})
                self.assertTrue(o['interrupt_exist_connections'])
        with self.assertRaises(ValueError):
            n.render(base(['duplicate','duplicate']),self.items,{'probe_auth':{}})
        b=base(['no'])
        b['outbounds'].append({'type':'direct','tag':self.slots[0]})
        with self.assertRaises(ValueError):
            n.render(b,self.items,{'probe_auth':{}})

    def test_shared_and_global_guards_precede_account_and_direct_routes(self):
        source=base(['alice'])
        guards=[{'inbound': [n.INBOUND, 'other'], 'action':'resolve'},
                {'action':'reject','ip_is_private':True},
                {'action':'reject','inbound':['other',n.INBOUND],'ip_cidr':['192.0.2.0/24']}]
        direct={'action':'route','outbound':'direct'}
        source['route']['rules']=guards+[direct]
        rules=n.render(source,self.items,{'probe_auth':{}})['route']['rules']
        self.assertEqual(rules[len(self.items):len(self.items)+3],guards)
        self.assertEqual(rules[-3]['auth_user'],['alice'])
        self.assertEqual(rules[-2],{'inbound':[n.INBOUND],'action':'reject'})
        self.assertEqual(rules[-1],direct)

    def test_ambiguous_route_before_guard_is_rejected(self):
        source=base(['alice'])
        source['route']['rules'].insert(0,{'action':'route','outbound':'direct'})
        with self.assertRaisesRegex(ValueError,'ambiguous guard'):
            n.render(source,self.items,{'probe_auth':{}})

    def test_removed_users_and_empty_pool(self):
        cfg=n.render(base([]),[],{})
        self.assertEqual([],cfg['inbounds'])
        self.assertFalse(any('auth_user' in r for r in cfg['route']['rules']))
        self.assertEqual(n.redistribute([],{}, {n.EMPTY:n.BLOCK}, {},set()),{n.EMPTY:n.BLOCK})
        self.assertEqual(n.redistribute([],{}, self.state, {},set()),self.state)

    def test_two_protocols_one_exit_and_transport_recovery(self):
        self.service.health_round()
        picked=next(t for t in self.tags[:2] if t in self.state.values())
        other=next(t for t in self.tags[:2] if t!=picked)
        self.live = {k for k,v in self.state.items() if v==picked}
        self.assertEqual(sum(v in self.tags[:2] for v in self.state.values()),4)
        self.ok[picked] = False
        self.service.health_round()
        self.assertTrue(all(self.state[k]==other for k in self.live))
        self.assertNotIn(picked,self.state.values())
        self.ok[other] = False
        self.service.health_round()
        self.assertEqual(set(self.state.values()),{self.tags[2]})
        self.ok[picked]=True
        self.service.health_round()
        self.assertEqual(set(self.state.values()),{self.tags[2]})
        self.service.health_round()
        self.assertEqual(sum(v==picked for v in self.state.values()),4)
        self.assertTrue(all(self.state[k]==self.tags[2] for k in self.live))

    def test_broken_all_then_recovery_then_expired(self):
        self.service.health_round()
        self.ok = dict.fromkeys(self.tags,False)
        self.service.health_round()
        self.assertEqual(set(self.state.values()),{n.BLOCK})
        self.assertEqual(n.read(n.STATUS)['active'],n.BLOCK)
        self.ok[self.tags[-1]]=True
        self.service.health_round()
        self.assertEqual(set(self.state.values()),{self.tags[-1]})
        n.atomic(n.POOL,dict(self.pool,received_at=int(time.time())-300))
        self.service.health_round()
        self.assertEqual(set(self.state.values()),{n.BLOCK})
        self.assertIn('expired',n.read(n.STATUS)['state'])

    def test_reject_incomplete_or_stale_round(self):
        with self.assertRaises(n.GenerationMismatch):
            self.service.commit(self.items,self.state,{})
        n.atomic(n.POOL,dict(self.pool,exits=self.items[:1]))
        self.assertIsNone(self.service.commit(self.items,self.state,self.ok))
        self.assertEqual(set(self.state.values()),{n.BLOCK})
        self.assertFalse(n.gate_failed(self.items, self.tags[0]))

    def test_pool_change_cannot_leave_success_from_the_previous_round(self):
        self.service.health_round()
        self.assertEqual(n.read(n.STATUS)['active'], 'balanced')
        def change_during_probe(rows, auth):
            n.atomic(n.POOL, dict(self.pool, exits=self.items[:1]))
            return [(row, True) for row in rows]
        with patch.object(n, 'parallel_checks', change_during_probe):
            self.service.health_round()
        self.assertEqual(n.read(n.STATUS)['active'], n.BLOCK)
        self.assertIn('source changed', n.read(n.STATUS)['state'])

    def test_expiry_while_checking_clears_previous_success(self):
        self.service.health_round()
        def expire_during_probe(rows, auth):
            n.atomic(n.POOL, dict(self.pool, received_at=int(time.time()) - 300))
            return [(row, False) for row in rows]
        with patch.object(n, 'parallel_checks', expire_during_probe):
            self.service.health_round()
        self.assertEqual(n.read(n.STATUS)['active'], n.BLOCK)
        self.assertEqual(set(self.state.values()), {n.BLOCK})

    def test_account_count_and_public_status(self):
        self.live = set(self.slots[:3])
        self.service.health_round()
        report=n.read(n.STATUS)
        self.assertEqual(report['active'],'balanced')
        self.assertEqual(sum(r['assigned'] for r in report['routes']),8)
        self.assertEqual(sum(r['connected'] for r in report['routes']),3)
        self.assertTrue(all(r['connected']<=r['assigned'] for r in report['routes']))
        self.assertTrue(all(k not in json.dumps(report) for k in self.slots))
        self.assertTrue(all(set(r)=={'name','type','tag','passed','assigned','connected'} for r in report['routes']))
        self.live=None
        old=self.state.copy()
        self.service.health_round()
        self.assertEqual(old,self.state)
        self.assertTrue(all('connected' not in r for r in n.read(n.STATUS)['routes']))

    def test_no_direct_selector_when_nothing_healthy(self):
        with patch.object(n,'plan',return_value=dict.fromkeys(self.state,'direct')):
            with self.assertRaises(ValueError):
                self.service.health_round()
        self.assertEqual(set(self.state.values()),{n.BLOCK})

    def test_grace_period_ends_without_extra_migrations(self):
        self.live = set(self.slots[:3])
        with patch.object(n.time,'monotonic',return_value=10):
            self.assertEqual(self.service.activity(set(self.slots)),self.live)
        self.live=set()
        with patch.object(n.time,'monotonic',return_value=20):
            self.assertEqual(self.service.activity(set(self.slots)),set(self.slots[:3]))
        with patch.object(n.time,'monotonic',return_value=10+n.IDLE_GRACE):
            self.assertEqual(self.service.activity(set(self.slots)),set())

    def test_order_and_empty_membership(self):
        self.assertEqual(n.slot_map(['a','b','c']),n.slot_map(['c','a','b']))
        self.assertEqual(n.slot_map([]),{})


class ControlTest(unittest.TestCase):
    def test_legacy_only_for_block(self):
        with patch.object(n,'get_json',return_value={'proxies':{n.SELECTOR:{'now':'prev'}}}):
            self.assertEqual(n.selectors(),{n.SELECTOR:'prev'})
            with self.assertRaises(n.GenerationMismatch):
                n.active_for([])

    def test_all_selectors_must_match_generation(self):
        current={s:{'now':n.BLOCK,'all':[n.BLOCK]} for s in n.slot_map(['x','y']).values()}
        with patch.object(n, 'get_json',return_value={'proxies':current}):
            self.assertEqual(len(n.active_for([])),2)
            list(current.values())[-1]['all']=['unexpected']
            with self.assertRaises(n.GenerationMismatch):
                n.active_for([])

    def test_synthetic_probes_do_not_count(self):
        slot=next(iter(n.slot_map(['user']).values()))
        data={'connections':[{'metadata':{},'chains':['probe']},{'metadata':{},'chains':[slot,'tag']},{'metadata':{},'chains':[slot,'tag']}]}
        with patch.object(n,'get_json',return_value=data):
            self.assertEqual(n.connected({slot}),{slot})
        with patch.object(n,'get_json',side_effect=TimeoutError()):
            self.assertIsNone(n.connected({slot}))
