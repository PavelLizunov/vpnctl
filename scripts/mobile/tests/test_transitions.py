import time, unittest, copy
import coordinator as c
import distinct as d
from test_coordinator import snapshot

class Transitions(unittest.TestCase):
    def test_pending_never_adds_routes(self):
        snap=snapshot(('a','a','c'))
        goal={i:c.contents(p['policy']) for i,p in snap.items()}
        for p in snap.values():p['policy']=None
        sent=[]
        c.apply_all(snap,goal,True,sent.append,lambda:None)
        for request in sent[0].values():
            p=request['policy']
            self.assertTrue(p['pending'])
            self.assertFalse(any(p['allow'].values()))
            states={'x':'a','y':'b','z':d.n.BLOCK}
            self.assertEqual(d.choose([],states,p,{},['a','c'],set()),dict(x='a',y=d.n.BLOCK,z=d.n.BLOCK))

    def test_no_activity_churn_and_isolated_failure(self):
        snap=snapshot(('a','a','c'))
        hosts={k:(k,'normal') for k in 'abcdef'}
        for row in snap.values():
            row.update(policy=None,at=time.time(),busy=[],good=list(hosts),
                       names={k:k for k in hosts},current={str(j):'a' for j in range(52)})
        goal=c.propose(snap,hosts)
        for i,p in goal.items():
            snap[i]['policy']=p
            snap[i]['current']={u:v[0] for u,v in p['allow'].items()}
        snap['byte']['busy']=list(snap['byte']['current'])[:20]
        self.assertEqual(goal,c.propose(snap,hosts))
        snap['kate']['good'].remove('b')
        new=c.propose(snap,hosts)
        for i,p in new.items():
            for u,choices in p['allow'].items():
                if i!='kate' or snap[i]['current'][u]!='b':
                    self.assertEqual(choices[0],snap[i]['current'][u])
