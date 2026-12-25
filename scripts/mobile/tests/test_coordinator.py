import copy
import unittest
import time
import coordinator as c


def policies(values):
    return {i:dict(version=1,revision=str(j),allow={'a':list(values[j])},eligible=['u','v','w','z'],drain={}) for j,i in enumerate(c.ENTRIES)}


def snapshot(values):
    return {i:dict(policy=p,current={'a':next(iter(p['allow']['a']),None)},mapping='map',pool=['routes']) for i,p in policies(values).items()}


class Coordination(unittest.TestCase):
    def simulate(self,old,new,fail=None):
        store=snapshot(old)
        goal={k:c.contents(v) for k,v in policies(new).items()}
        stages=[]
        def advance(requests):
            stages.append(requests)
            for i,r in requests.items():
                if fail==(len(stages),i):raise RuntimeError('delayed')
                self.assertEqual(store[i]['policy']['revision'],r['revision'])
                store[i]['current']={'a':next(iter(r['policy']['allow']['a']),None)}
                store[i]['policy']=r['policy']
                c.owners({k:v['policy'] for k,v in store.items()})
        try:
            c.apply_all(copy.deepcopy(store),goal,False,advance,lambda:None)
        except RuntimeError:
            entrance=fail[1]
            delayed=stages[-1][entrance]
            fail=None
            c.apply_all(copy.deepcopy(store),goal,False,advance,lambda:None)
            # A delayed write must fail CAS even if its old plan was empty.
            self.assertNotEqual(delayed['revision'],store[entrance]['policy']['revision'])
        self.assertEqual({i:c.contents(row['policy']) for i,row in store.items()},goal)
        return stages

    def test_move_fences_even_with_partial_apply(self):
        for failure in (None,(1,'kate'),(1,'byte'),(1,'loud'),(2,'kate'),(2,'byte'),(2,'loud')):
            stages=self.simulate(('uz','v','w'),('v','wz','u'),failure)
            self.assertGreaterEqual(len(stages),2)
            self.assertTrue(all(not r['policy']['allow']['a'] for r in stages[0].values()))

    def test_failed_prior_switch(self):
        snap=snapshot(('u','v',''))
        snap['loud']['current']['a']='w'
        prev={i:row['policy'] for i,row in snap.items()}
        after=policies(('uw','v',''))
        stage,_=c.phases(prev,after,snap)
        self.assertEqual(stage['kate']['allow']['a'],['u'])

    def test_noop(self):
        self.assertEqual(self.simulate(('u','v','w'),('u','v','w')),[])

    def test_no_unsafe_plans(self):
        with self.assertRaises(ValueError):c.owners(policies(('u','v','uw')))
        with self.assertRaises(ValueError):c.owners(policies(('u','u','w')))

    def test_policy_change_interruption(self):
        calls=[]
        def verify():
            if calls:raise RuntimeError()
        goal={i:c.contents(v) for i,v in policies(('w','v','u')).items()}
        with self.assertRaises(RuntimeError):c.apply_all(snapshot(('u','v','w')),goal,False,calls.append,verify)
        self.assertEqual(len(calls),1)

    def test_automatic_replacement(self):
        snap=snapshot(('z','z','v'))
        names={k:k for k in 'uvwxz'}
        hosts={k:(k,'normal') for k in names}
        hosts['z']=('z','drain')
        hosts['x']=('x','deny')
        for row in snap.values():
            row.update(policy=None,at=time.time(),busy=['a'],good=list(names),names=names)
        goal=c.propose(snap,hosts)
        c.owners(goal)
        self.assertEqual(sum(bool(p['drain']) for p in goal.values()),1)
        for i,p in goal.items():
            self.assertEqual(len(p['allow']['a']),1)
            self.assertTrue(set(p['allow']['a'])<=set('uvw'))
        snap['kate']['busy']=[]
        snap['byte']['busy']=[]
        goal=c.propose(snap,hosts)
        self.assertFalse(any(p['drain'] for p in goal.values()))

    def test_geography_survives_rebalance_failure_and_recovery(self):
        names = {key: key for key in ('eu', 'us')}
        hosts = {'eu': ('eu', 'preferred'), 'us': ('us', 'normal')}
        users = ['a', 'b', 'c']
        row = dict(at=time.time(), names=names, good=list(names), mature=list(names),
                   current=dict.fromkeys(users, 'eu'), busy=[],
                   policy={'allow': {u: ['eu', 'us'] for u in users}})
        def step():
            policy = c.propose({'one': row}, hosts)['one']
            row['policy'] = policy
            row['current'] = {u: v[0] for u, v in policy['allow'].items()}
            return list(row['current'].values())

        self.assertEqual(step(), ['eu'] * 3)
        row['good'] = ['us']
        self.assertEqual(step(), ['us'] * 3)
        row['busy'] = ['a']
        row['good'] = list(names)
        self.assertEqual(step(), ['us', 'eu', 'eu'])
        row['busy'] = []
        self.assertEqual(step(), ['eu'] * 3)
        self.assertEqual(step(), ['eu'] * 3)
