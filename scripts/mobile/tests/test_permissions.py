import unittest
import distinct as d

def row(tag,addr):
    return dict(name=tag[:1],outbound=dict(tag=tag),expected_ips=[addr])


class Permissions(unittest.TestCase):
    def setUp(self):
        self.exits=[row('a1','1.1.1.1'),row('a2','1.1.1.1'),row('b','8.8.8.8'),row('c','9.9.9.9')]
        self.m={'s':d.account('one')}
        self.tag=d.topology(self.exits)
        self.policy=d.checked(dict(version=1,revision='d'*32,eligible=sorted(set(self.tag.values())),allow={self.m['s']:[self.tag['a1'],self.tag['b']]},drain={}))
    def choice(self,old,good,busy=False):
        return d.choose(self.exits,{'s':old},self.policy,self.m,good,{'s'} if busy else set())['s']
    def test_protocol_reserve_and_loss(self):
        self.assertEqual(self.choice('a1',['a2','b','c'],True),'a2')
        self.assertEqual(self.choice('a1',['b','c'],True),'b')
        self.assertEqual(self.choice('a1',['c'],True),d.n.BLOCK)
        self.assertEqual(self.choice('b',['a1','b','c'],True),'b')
        self.assertEqual(self.choice('b',['a1','b','c']),'a1')
        self.assertEqual(self.choice('c',['a1','b','c'],True),'a1')
    def test_new_account_never_inherits_a_slot(self):
        self.m={'s':d.account('new')}
        self.assertEqual(self.choice('a1',['a1','b','c'],True),d.n.BLOCK)
    def test_retiring(self):
        p=self.policy
        p['eligible'].remove(self.tag['c'])
        p['drain'][self.m['s']]=self.tag['c']
        self.assertEqual(self.choice('c',['a1','c'],True),'c')
        self.assertEqual(self.choice('c',['a1','c']),'a1')
        self.assertEqual(self.choice('a1',['c'],True),d.n.BLOCK)
        self.assertEqual(self.choice('c',['a1'],True),'a1')
        self.assertNotIn('c', d.allowed_tags(self.exits,p,{'s':'a1'},self.m))
        self.exits[0]['outbound']['detour']='c'
        self.assertEqual(self.choice('a1',['a1','b'],True),'b')
    def test_ambiguous_ip(self):
        with self.assertRaises(ValueError):
            d.physical(dict(expected_ips=['1.1.1.1','8.8.8.8']))
