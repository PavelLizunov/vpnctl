"""One non-overlapping set of verified egresses per account and entrance."""
import collections
import concurrent.futures
import fcntl
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
import time
from matching import plan

ENTRIES=('kate','byte','loud')
TARGET='/opt/kate-mobile/exclusive-v1/distinct.py'
INV='file:/var/lib/vpnctl/inv.db?mode=ro'
EXCLUDED=Path('/etc/mobile-distinct/excluded-exits.json')
EUROPE_FIRST=Path('/etc/mobile-distinct/prefer-europe')
CITY_DB=Path('/var/lib/vpnctl/geoip/GeoLite2-City.mmdb')
LOCK=Path('/run/mobile-distinct/plan.lock')


def require(ok, message):
    if not ok:
        raise ValueError(message)


def address_key(address):
    return hashlib.sha256(('mobile-address-v1|'+str(ipaddress.ip_address(address))).encode()).hexdigest()


def inventory():
    try:
        excluded=json.loads(EXCLUDED.read_bytes())
    except FileNotFoundError:
        excluded=[]
    require(isinstance(excluded,list) and all(isinstance(v,str) and v and v==v.strip() for v in excluded),
            'invalid Mobile exclusions')
    with sqlite3.connect(INV,uri=True,timeout=4) as db:
        db.execute('pragma query_only=ON')
        data=db.execute("""
        SELECT trim(s.display_name),s.address,s.ssh_port,s.trusted_host_fingerprint is not null,
               p.data is not null,coalesce(r.active,0) or coalesce(r.held,0),
               s.suppressed_at is null and s.client_detour_via is null,s.id
        FROM servers s
        LEFT JOIN serverscamp_auto_policies p ON p.server_id=s.id
        LEFT JOIN serverscamp_replacements r ON r.server_id=s.id
        WHERE s.role='vpn-exit'
        """).fetchall()
    entries={}
    hosts={}
    seen=set()
    ordinary={}
    for label,address,port,pinned,auto,changing,direct,server_id in data:
        if not label:continue
        if label.endswith(' Mobile'):
            name=label.split(' ')[0].lower()
            require(name in ENTRIES and label==name.title()+' Mobile' and name not in entries and pinned and direct and not changing,'invalid entrance')
            entries[name]=(str(ipaddress.ip_address(address)),int(port))
            continue
        try:key=address_key(address)
        except ValueError:continue
        require(label not in seen and key not in hosts,'ambiguous egress in inventory')
        hosts[key]=(label,'deny' if changing or not pinned or server_id in excluded else ('drain' if auto else 'normal'))
        if hosts[key][1]=='normal':
            ordinary[key]=address
        seen.add(label)
    if EUROPE_FIRST.is_file():
        import maxminddb
        with maxminddb.open_database(str(CITY_DB)) as reader:
            for key,address in ordinary.items():
                record=reader.get(address) or {}
                if record.get('continent',{}).get('code')=='EU':
                    hosts[key]=(hosts[key][0],'preferred')
    require(set(entries)==set(ENTRIES),'missing entrance')
    return entries,hosts


def invoke(name,endpoint,operation,request=None):
    addr,port=endpoint
    root=Path('/etc/kate-mobile-publisher') if name=='kate' else Path.home()/'.config'/(name+'-mobile')
    python='/usr/bin/python3.11' if name=='loud' else '/usr/bin/python3'
    args=['/usr/bin/ssh','-F','/dev/null','-o','BatchMode=yes','-o','ConnectTimeout=5',
          '-o','StrictHostKeyChecking=yes','-o','GlobalKnownHostsFile=/dev/null',
          '-o',f'UserKnownHostsFile={root}/known_hosts','-o','IdentitiesOnly=yes',
          '-i','/var/lib/vpnctl/.ssh/id_ed25519','-p',str(port),'root@'+addr,
          python,'-B',TARGET,operation]
    result=subprocess.run(args,input=json.dumps(request).encode(),capture_output=True,timeout=12)
    if result.returncode or len(result.stdout)>2000000:
        raise RuntimeError(name+' '+operation+' unavailable')
    if request is not None:
        require(result.stdout.strip()==b'ok','no acknowledgement')
        return
    return json.loads(result.stdout)


def group_call(entries,op,requests=None):
    with concurrent.futures.ThreadPoolExecutor(3) as pool:
        futures={i:pool.submit(invoke,i,entries[i],op,requests[i] if requests else None) for i in ENTRIES}
        return {i:f.result() for i,f in futures.items()}


def reservations(p):
    for user,order in p['allow'].items():
        for key in order:
            yield user,key
    yield from p['drain'].items()


def owners(policies):
    out={}
    for i,policy in policies.items():
        for pair in reservations(policy):
            require(pair not in out,'overlap in exclusive grants')
            out[pair]=i
    return out


def propose(snap,hosts):
    current,healthy,busy,previous,permitted={},{},{},{},{}
    drains={i:{} for i in snap}
    preferred={k for k,(_,mode) in hosts.items() if mode=='preferred'}
    retained=set()
    for i in sorted(snap):
        row=snap[i]
        require(-10<=time.time()-row['at']<35,'old snapshot')
        current[i]=row['current']
        busy[i]=set(row['busy'])
        previous[i]=row['policy']['allow'] if row['policy'] else {}
        require(len(set(row['names'].values()))==len(row['names']),'duplicate label')
        verified={k for k,label in row['names'].items() if k in hosts and hosts[k][0]==label}
        permitted[i]={k for k in verified if hosts[k][1] in ('normal','preferred')}
        healthy[i]=set(row['good']) & permitted[i]
    # Keep one working retiring path only for an already active account. It is
    # never part of a candidate list or a reserve, including on the other nodes.
    for i in sorted(snap):
        row=snap[i]
        for user in sorted(busy[i]):
            key=current[i].get(user)
            if (key in row['good'] and key in hosts and hosts[key]==(row['names'].get(key),'drain')
                    and (user,key) not in retained):
                drains[i][user]=key
                retained.add((user,key))
    previous={i:{u:lst for u,lst in v.items() if u in current[i]} for i,v in previous.items()}
    ongoing=any(s['policy'] and not s['policy'].get('pending') for s in snap.values())
    allow=plan(current,healthy,busy,previous,preserve=ongoing,preferred=preferred)
    # Load-only moves require 3 min of continuous proof. Never use a
    # lower-priority reserve just because it has fewer assignments.
    if ongoing:
        for i,options in allow.items():
            mature=set(snap[i].get('mature',[]))
            counts=collections.Counter(v[0] for v in options.values() if v)
            for u,choices in options.items():
                if u in busy[i] or len(choices)<2:continue
                old=choices[0]
                candidates=[e for e in choices[1:] if e in mature
                            and (e in preferred)==(old in preferred) and counts[old]-counts[e]>=2]
                if not candidates:continue
                new=min(candidates,key=lambda e:(counts[e],e))
                pos=choices.index(new)
                choices[pos],choices[0]=old,new
                counts[new]+=1
                counts[old]-=1
    require(allow.keys()==current.keys(),'partial plan')
    result={}
    for i,options in allow.items():
        require(options.keys()==current[i].keys(),'missing user')
        require(all(set(v)<=healthy[i] for v in options.values()),'unverified assignment')
        result[i]=dict(version=1,allow=options,eligible=sorted(permitted[i]),drain=drains[i])
    owners(result)
    return result


def phases(before,after,snap):
    prev=owners(before)
    owners(after)
    # A previous change may have persisted the new policy but failed partway
    # through switching the selectors. Actual ownership must also be fenced.
    observed=collections.defaultdict(set)
    for name,row in snap.items():
        for user,key in row['current'].items():
            if key is not None:observed[user,key].add(name)
    reduced={}
    for i,p in after.items():
        def usable(user,key):
            # On cutover, one copy of an existing duplicate can stay put.
            # No other entrance may newly acquire that address in this phase.
            return prev.get((user,key),i)==i and (not (observed[user,key]-{i})
                    or (before[i].get('pending') and i in observed[user,key]))
        limited={u:[e for e in choices if usable(u,e)] for u,choices in p['allow'].items()}
        drain={u:e for u,e in p['drain'].items() if usable(u,e)}
        reduced[i]=dict(p,allow=limited,drain=drain)
    owners(reduced)
    return reduced,after


def contents(p):
    return {k:v for k,v in p.items() if k!='revision'}


def apply_all(snap,goal,bootstrap,send,recheck):
    before={i:snap[i]['policy'] for i in snap}
    if bootstrap:
        require(not any(before.values()),'already synchronised')
        # Prepare only. A partial rollout must not gain any new exit.
        stages=[{i:dict(p,pending=True,allow={u:[] for u in p['allow']},
                        drain={},seen=snap[i].get('seen',{}),since=snap[i].get('since',{}))
                 for i,p in goal.items()}]
    else:
        owners(before)
        if all(contents(before[i])==goal[i] for i in goal) and all(
            key is None or key in goal[i]['allow'][u] or key==goal[i]['drain'].get(u)
            for i in goal for u,key in snap[i]['current'].items()):
            return 0
        stages=phases(before,goal,snap)
    count=0
    for target in stages:
        if count and all(contents(before[i])==target[i] for i in target):break
        recheck()
        requests={}
        for i in ENTRIES:
            requests[i]={'revision':before[i]['revision'] if before[i] else None,
                         'policy':dict(target[i],revision=secrets.token_hex(16)),
                         'mapping':snap[i]['mapping'],'pool':snap[i]['pool'],'bootstrap':bootstrap,
                         'busy':snap[i].get('busy',[]),'retiring':snap[i].get('retiring',[])}
        # Even unchanged hosts must fence any earlier in-flight command.
        send(requests)
        recheck()
        before={i:r['policy'] for i,r in requests.items()}
        count+=1
    return count


def report(snap,goal):
    users=collections.defaultdict(list)
    live=collections.defaultdict(list)
    for i,row in snap.items():
        for u,key in row['current'].items():
            users[u].append(key)
            if u in row['live']:live[u].append(key)
    def overlaps(table):
        return sum(len([k for k in ks if k])>len(set(ks)-{None}) for ks in table.values())
    print('accounts',len(users),'duplicate',overlaps(users),'live_duplicate',overlaps(live),
          'blocked',sum(l.count(None) for l in users.values()),flush=True)
    for i,p in goal.items():
        counts=collections.Counter(v[0] for v in p['allow'].values() if v)
        print(i, 'available',len(set(snap[i]['good']) & set(p['eligible'])),
              'assigned',sum(counts.values()),'distribution',sorted(counts.values()),
              'with_backup',sum(len(v)>1 for v in p['allow'].values()),
              'retiring',len(p['drain']),flush=True)


def observe_bootstrap(entries, hosts):
    """Observe the old monitors for a full grace interval before cutover."""
    seen = {i: {} for i in entries}
    since = {i: {} for i in entries}
    generation = None
    started = last = time.monotonic()
    while True:
        snap = group_call(entries, 'initial')
        now = time.monotonic()
        require(now - last < 30, 'activity sampling interrupted')
        last = now
        current = {i: (row['mapping'], row['pool']) for i, row in snap.items()}
        require(generation is None or generation == current, 'bootstrap topology changed')
        generation = current
        require(inventory() == (entries, hosts), 'inventory changed')
        for i, row in snap.items():
            stamp = row['at']
            require(-10 <= time.time() - stamp < 35, 'stale observation')
            seen[i] = {u: t for u, t in seen[i].items() if 0 <= stamp - t < 180}
            seen[i].update({u: stamp for u in row['live']})
            since[i] = {key: since[i].get(key, stamp) for key in row['good']}
            row['seen'] = seen[i]
            row['busy'] = sorted(set(row['busy']) | set(seen[i]))
            row['since'] = since[i]
        if now - started >= 180:
            return snap
        time.sleep(6)


def sync(mode):
    initial=mode in ('initial','bootstrap')
    entries,hosts=inventory()
    if mode=='bootstrap':
        snap=observe_bootstrap(entries,hosts)
    else:
        snap=group_call(entries,'initial' if initial else 'snapshot')
    for row in snap.values():row['retiring']=[key for key,(_,mode) in hosts.items() if mode=='drain']
    goal=propose(snap,hosts)
    report(snap,goal)
    if mode in ('initial','check'):return
    if initial:
        require(all(all(row['allow'].values()) for row in goal.values()),'partial bootstrap')
        require(not any(v[1]=='deny' for k,v in hosts.items() if any(k in s['names'] for s in snap.values())),'replacement in progress')
    def recheck():
        require((entries,hosts)==inventory(),'inventory changed')
    count=apply_all(snap,goal,initial,lambda r:group_call(entries,'accept',r),recheck)
    print('confirmed stages',count,flush=True)


if __name__=='__main__':
    mode,=sys.argv[1:]
    require(mode in ('initial','bootstrap','check','sync'),'bad action')
    try:
        if mode in ('initial','check'):
            sync(mode)
        else:
            with LOCK.open('a') as fd:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                sync(mode)
    except Exception as exc:
        # Never log payloads, identifiers, connection metadata or tracebacks.
        print('coordination incomplete',type(exc).__name__,file=sys.stderr)
        sys.exit(1)
