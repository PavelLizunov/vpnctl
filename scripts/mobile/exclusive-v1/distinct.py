"""Per-account exclusive exit grants. Only the local monitor can use them."""
import collections
import grp
import hashlib
import importlib.util
import ipaddress
import json
import os
from pathlib import Path
import re
import sys
import time

sys.dont_write_bytecode = True
# Same sibling layout in this checkout and under /opt/kate-mobile.
BASE = Path(__file__).absolute().parent.parent / 'current'
sys.path.insert(0, str(BASE))
spec = importlib.util.spec_from_file_location('router', BASE / 'kate-node.py')
n = importlib.util.module_from_spec(spec)
spec.loader.exec_module(n)
CONFIG = Path('/run/kate-mobile/config.json')
RECENT = n.STATUS.with_name('activity.json')
POLICY = n.ROOT / 'exclusive.json'


def digest(text):
    return hashlib.sha256(text.encode()).hexdigest()


def account(name):
    if not isinstance(name, str) or not name:
        raise ValueError('invalid user')
    return digest('mobile-account-v1|' + name)


def physical(row):
    addresses = n.expected_egress(row)
    if len(addresses) != 1:
        raise ValueError('ambiguous egress address')
    return digest('mobile-address-v1|' + str(next(iter(addresses))))


def valid_key(value):
    return isinstance(value, str) and re.fullmatch('[a-f0-9]{64}', value)


def checked(policy):
    if policy['version'] != 1 or not re.fullmatch('[a-f0-9]{32}',policy['revision']):
        raise ValueError('invalid policy')
    ids = policy['eligible']
    if not isinstance(ids,list) or len(ids)>128 or not all(map(valid_key,ids)) or len(ids)!=len(set(ids)):
        raise ValueError('invalid servers')
    for who, choices in policy['allow'].items():
        if not valid_key(who) or not isinstance(choices,list) or len(choices)!=len(set(choices)) or not set(choices)<=set(ids):
            raise ValueError('invalid options')
    for who, old in policy['drain'].items():
        if not valid_key(old) or old in ids or who not in policy['allow']:
            raise ValueError('invalid retained session')
    return policy


def wiring(state):
    if set(state)=={n.EMPTY}:
        return {}
    cfg = n.read(CONFIG)
    pairs = [(r['outbound'],account(r['auth_user'][0])) for r in cfg['route']['rules']
             if r.get('inbound')==[n.INBOUND] and r.get('action')=='route' and len(r.get('auth_user',[]))==1]
    result = dict(pairs)
    if set(result)!=set(state) or len(pairs)!=len(result) or len(set(result.values()))!=len(result):
        raise n.GenerationMismatch('slot mapping changed')
    return result


def topology(exits):
    return {r['outbound']['tag']:physical(r) for r in exits}


def allowed_tags(exits,policy,state,mapping):
    hosts=topology(exits)
    if policy.get('pending'):return set(hosts)
    permitted=set(policy['eligible'])
    retiring={hosts.get(t) for s,t in state.items() if s in mapping and
              hosts.get(t)==policy['drain'].get(mapping[s])}
    tags={tag for tag,key in hosts.items() if key in permitted or key in retiring}
    hops={r['outbound']['tag']:r['outbound'].get('detour') for r in exits}
    while True:
        valid={t for t in tags if not hops[t] or (hops[t] in tags and hosts[hops[t]] in permitted)}
        if tags==valid:
            return valid
        tags=valid


def choose(exits,state,policy,mapping,passed,busy,old=None):
    if set(state)=={n.EMPTY}:
        return {n.EMPTY:n.BLOCK}
    if policy.get('pending'):
        return {s:t if t in passed else n.BLOCK for s,t in state.items()}
    by_tag=topology(exits)
    choices=collections.defaultdict(list)
    for tag in sorted(allowed_tags(exits,policy,state,mapping) & set(passed)):
        choices[by_tag[tag]].append(tag)
    goal={}
    for slot, selected in state.items():
        who=mapping[slot]
        grants=policy['allow'].get(who,[])
        prev=selected if selected!=n.BLOCK else (old or {}).get(slot)
        last=by_tag.get(prev)
        # A draining IP is never reassigned, even if its probe recovers.
        if slot in busy and selected in choices.get(last,[]) and policy['drain'].get(who)==last:
            goal[slot]=selected
            continue
        usable=[key for key in grants if choices.get(key)]
        if not usable:
            goal[slot]=n.BLOCK
            continue
        key=last if slot in busy and last in usable else usable[0]
        goal[slot]=prev if prev in choices[key] else choices[key][0]
    return goal


def recent(now):
    try:
        stored=n.read(RECENT)
    except FileNotFoundError:
        return {}
    return {k:v for k,v in stored['seen'].items() if 0<=now-v<n.IDLE_GRACE}


def policy_state():
    return checked(n.read(POLICY))


def snapshot(bootstrap=False):
    with n.lock():
        pool=n.read(n.POOL)
        if not n.fresh(pool):
            raise ValueError('expired')
        exits=pool['exits']
        state=n.active_for(exits)
        by_tag=topology(exits)
        mapping=wiring(state)
        live=n.connected(set(state))
        if live is None:
            raise ValueError('activity unavailable')
        ts=int(time.time())
        active=set(recent(ts)) | {mapping[k] for k in live if k in mapping}
        status=n.read(n.STATUS)
        if bootstrap:
            if status.get('active')!='balanced' or not 0<=ts-status['checked_at']<45:
                raise ValueError('invalid bootstrap report')
            good={r['tag'] for r in status['routes'] if r['passed']}
            policy=None
            mature=[]
            if POLICY.exists():
                raise ValueError('already bootstrapped')
        else:
            policy=policy_state()
            observation=n.read(RECENT)
            if (not 0<=ts-observation['at']<45 or observation['pool']!=sorted(by_tag)
                    or observation['mapping']!=fingerprint(mapping)):
                raise ValueError('waiting for fresh observations')
            good=set(observation['stable'])
            mature=[k for k,since in observation.get('since',{}).items() if ts-since>=180]
        names={physical(r):r['name'] for r in exits}
        if len(set(names.values()))!=len(names) or any(names[physical(r)]!=r['name'] for r in exits):
            raise ValueError('ambiguous inventory')
        return dict(policy=policy,mature=mature,current={v:by_tag.get(state[k]) for k,v in mapping.items()},
                    mapping=fingerprint(mapping),busy=sorted(set(mapping.values()) & active),
                    live=sorted(mapping[k] for k in live if k in mapping),
                    good=sorted({by_tag[t] for t in good if t in by_tag}),names=names,
                    pool=sorted(by_tag),at=ts)


def fingerprint(mapping):
    return digest(json.dumps(mapping,sort_keys=True,separators=(',',':')))


def accept(request):
    # All operations are compare-and-swap. A lost ACK cannot grant an exit
    # to another entrance until the next complete review of all three.
    new=checked(request['policy'])
    with n.lock():
        current=policy_state() if POLICY.exists() else None
        if request['revision']!=(current['revision'] if current else None):
            raise ValueError('policy changed')
        pool=n.read(n.POOL)
        exits=pool['exits']
        if not n.fresh(pool) or sorted(topology(exits))!=request['pool']:
            raise ValueError('pool changed')
        state=n.active_for(exits)
        mapping=wiring(state)
        if fingerprint(mapping)!=request['mapping'] or set(new['allow'])!=set(mapping.values()):
            raise ValueError('accounts changed')
        if not current:
            if not request.get('bootstrap') or not new.get('pending') or any(new['allow'].values()) or new['drain']:
                raise ValueError('no base policy')
            n.atomic(POLICY,new,grp.getgrnam('sing-box').gr_gid)
            return
        obs=n.read(RECENT)
        if (not 0<=time.time()-obs['at']<29 or obs['pool']!=request['pool']
                or obs['mapping']!=request['mapping']):
            raise ValueError('wait for new checks')
        live=n.connected(set(state))
        if live is None:
            raise ValueError('missing flows')
        tags=topology(exits)
        # Replan instead of evicting an account that became busy in flight.
        for slot in live:
            key=tags.get(state[slot])
            user=mapping.get(slot)
            if (key and key in (set(new['eligible'])|set(request.get('retiring',[]))) and state[slot] in obs['stable']
                    and key not in new['allow'].get(user,[]) and user not in request.get('busy',[])):
                raise ValueError('new flow')
        previous_activity=recent(time.time())
        busy=live | {s for s,a in mapping.items() if a in previous_activity}
        # A locally failed tag may have been blocked during an in-flight check.
        # Never revive it based on the previous observation.
        desired=choose(exits,state,new,mapping,obs['stable'],busy)
        for slot in state:
            if ((state[slot]==n.BLOCK and current['allow'].get(mapping.get(slot)))
                    or (slot in live and state[slot]!=desired[slot])):
                # An active flow that lost its grant needs a new in-band
                # health proof before using a different transport.

                desired[slot]=n.BLOCK
        n.atomic(POLICY,new,grp.getgrnam('sing-box').gr_gid)
        n.switch(state,desired,exits)
        if n.active_for(exits)!=desired:
            raise ValueError('unconfirmed application')


class Monitor(n.Monitor):
    def __init__(self):
        super().__init__()
        initial=policy_state()
        self.activity_by_user={**initial.get('seen',{}),**recent(time.time())}
        self.since=initial.get('since',{})

    def observe(self,state,mapping):
        now=time.time()
        self.activity_by_user={a:t for a,t in self.activity_by_user.items() if 0<=now-t<n.IDLE_GRACE}
        live=n.connected(set(state))
        self.activity_by_user.update({mapping[k]:now for k in live or () if k in mapping})
        if live is None:
            return set(state)
        return {k for k,a in mapping.items() if a in self.activity_by_user}

    def health_round(self):
        pool=n.read(n.POOL)
        if not n.fresh(pool):
            with n.lock():
                if not n.fresh(n.read(n.POOL)):
                    n.block_all()
                    n.atomic(n.STATUS,{'active':n.BLOCK,'state':'source expired'})
            self.previous.clear()
            return
        exits=pool['exits']
        before=n.active_for(exits)
        mapping=wiring(before)
        self.observe(before,mapping)
        try:pol=policy_state()
        except (OSError,ValueError,TypeError,KeyError):
            pol={'pending':True}
        allowed=allowed_tags(exits,pol,before,mapping)
        selected=set(before.values())
        rows=sorted((r for r in n.probes(exits) if r['outbound']['tag'] in allowed),
                    key=lambda r:r['outbound']['tag'] not in selected)
        results={t:False for t in topology(exits)}
        auth=n.read(n.LEGACY)['probe_auth']
        for row,ok in n.parallel_checks(rows,auth):
            tag=row['outbound']['tag']
            results[tag]=ok
            if not ok:
                with n.lock():
                    if RECENT.is_file():
                        old=n.read(RECENT)
                        if tag in old['stable']:
                            old['stable'].remove(tag)
                            try:n.atomic(RECENT,old)
                            except OSError:print('Health update unavailable',flush=True)
                if tag in selected and not n.gate_failed(exits,tag):
                    self.previous.clear()
                    return
        passed={t for t,ok in results.items() if ok}
        stable=(passed & self.previous) or passed
        with n.lock():
            pool=n.read(n.POOL)
            if pool['exits']!=exits:
                self.previous.clear()
                return
            if not n.fresh(pool):
                n.block_all()
                self.previous.clear()
                n.atomic(n.STATUS,{'active':n.BLOCK,'state':'source expired'})
                return
            state=n.active_for(exits)
            mapping=wiring(state)
            busy=self.observe(state,mapping)
            try:current_policy=policy_state()
            except (OSError,ValueError,TypeError,KeyError):
                current_policy={'pending':True}
            goal=choose(exits,state,current_policy,mapping,stable,busy,before)
            n.switch(state,goal,exits)
            if not n.fresh(pool):
                n.block_all()
                self.previous.clear()
                n.atomic(n.STATUS,{'active':n.BLOCK,'state':'source expired'})
                return
            self.previous=passed
            tags=topology(exits)
            now=int(time.time())
            self.since={tags[t]:self.since.get(tags[t],now) for t in passed}
            try:
                n.atomic(RECENT,dict(at=now,seen=self.activity_by_user,since=self.since,
                                   stable=sorted(stable),pool=sorted(tags),
                                   mapping=fingerprint(mapping)))
                n.atomic(n.STATUS,n.report(exits,results,goal,n.connected(set(goal))))
            except (OSError,ValueError,TypeError,KeyError,RuntimeError):
                print('Health report unavailable',flush=True)


def main():
    op,=sys.argv[1:]
    if op=='monitor':
        n.Monitor=Monitor
        n.monitor()
    elif op in ('snapshot','initial'):
        print(json.dumps(snapshot(op=='initial')))
    elif op=='accept':
        accept(json.loads(sys.stdin.buffer.read(2000000)))
        print('ok')
    else:
        raise ValueError('invalid action')


if __name__=='__main__':
    try:main()
    except Exception as exc:
        print(type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
