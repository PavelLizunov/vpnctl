"""Collect canonical names and ignored status directly from Rust libtest on one detached revision."""
from collections import Counter
import hashlib, json, os, pathlib, re, subprocess, sys, time
P=pathlib.Path
def require(value, message):
    if not value: raise RuntimeError(message)
def run(*cmd):
    result=subprocess.run(cmd,text=True,capture_output=True,timeout=1800)
    if result.returncode:
        for line in result.stderr.splitlines():
            if re.match(r'(error|warning| *-->)',line): print(line[:160])
    require(result.returncode==0,f'{cmd[0]} exit={result.returncode}')
    return result.stdout
def get_list(stdout):
    tests=re.findall(r'^([\w:]+): test$',stdout,re.M)
    n=sum(map(int,re.findall(r'^(\d+) tests?, \d+ benchmarks?$',stdout,re.M)))
    require(n==len(tests),f'unparsed tests: {n} vs {len(tests)}')
    return tests
def normalized(crate,target,kind,case):
    if 'lib' in kind:return f'{crate}/lib/{case}'
    groups={'inventory':{'storage','monitoring','providers','fleet','services','subscriptions'},'protocols':{'protocols'},'kernels':{'kernels'},'cli':(),'daemon':(),'ssh':()}
    if target in groups[crate]:
        module,sep,name=case.partition('::')
        require(sep, 'missing module '+case)
        if module=='fleet_activity_contract' and name.startswith('tests::'):
            name='fleet_activity_contract::'+name[len('tests::'):]
        return f'{crate}/{module}/{name}'
    return f'{crate}/{target}/{case}'
def collect(sha,output,crates):
    require(run('git','rev-parse','HEAD').strip()==sha,'SHA mismatch')
    require(not run('git','status','--porcelain','--untracked-files=no'),'dirty tracked files')
    require(not run('git','branch','--show-current').strip(),'require detached checkout')
    os.environ.update(CARGO_TERM_COLOR='never',CARGO_PROFILE_TEST_DEBUG='0',CARGO_INCREMENTAL='0')
    print('LIST',sha,run('rustc','--version').strip(),flush=True)
    for crate in crates:
        pkg={'cli':'vpnctl','daemon':'vpnctld'}.get(crate,'vpnctl-'+crate)
        cmd=['cargo','test','--locked','-p',pkg]
        # Build the package's test dependencies independently of the test targets.
        run(*cmd,'--bins' if crate=='cli' else '--lib','--no-run')
        start=time.monotonic()
        raw=run(*cmd,'--tests','--no-run','--message-format=json')
        seconds=round(time.monotonic()-start,2)
        artifacts=[json.loads(x) for x in raw.splitlines() if x.startswith('{')]
        all_names=Counter(get_list(run(*cmd,'--tests','--','--list')))
        ignored=Counter(get_list(run(*cmd,'--tests','--','--ignored','--list')))
        got,got_ignored=Counter(),Counter()
        canonical={}
        targets=[]
        for x in artifacts:
            if not x.get('executable') or not x.get('profile',{}).get('test'):continue
            target=x['target']['name']
            kind=x['target']['kind']
            if 'test' in kind:targets.append(target)
            cases=get_list(run(x['executable'],'--list'))
            skipped=get_list(run(x['executable'],'--ignored','--list'))
            require(set(skipped)<=set(cases),'bad ignored list')
            got.update(cases)
            got_ignored.update(skipped)
            for case in cases:
                key=normalized(crate,target,kind,case)
                require(key not in canonical,'name collision '+key)
                canonical[key]=dict(ignored=case in skipped,binary=target,test=case)
        require(got==all_names and got_ignored==ignored and len(canonical)>1,'cargo/binary lists disagree')
        bins=len(targets)
        require(bins==len(set(targets)),'duplicate test binaries')
        data={'sha':sha,'targets':sorted(targets),'binaries':bins,'build_seconds':seconds,'test_map':canonical}
        P(f'{output}-{crate}.json').write_text(json.dumps(data,sort_keys=True,indent=1))
        print('LIST',crate,'binaries',bins,'tests',len(canonical),'ignored',sum(ignored.values()),'seconds',seconds,flush=True)
    require(not run('git','status','--porcelain','--untracked-files=no'),'dirty after listing')
def compare(before,after,crates):
    wave=os.environ['WAVE']
    counts={
        'w2a':{'protocols':(20,1),'kernels':(7,1)},
        'w2b':{'inventory':(75,7)},
        'w2c':{'cli':(2,2),'ssh':(4,4),'inventory':(7,7),'daemon':(33,33)},
    }[wave]
    require(sorted(crates)==sorted(counts),'incorrect package selection')
    for crate in crates:
        a,b=(json.loads(P(f'{p}-{crate}.json').read_text()) for p in (before,after))
        require((a['binaries'],b['binaries'])==counts[crate],'wrong number of test targets')
        if wave=='w2c':
            require(a['targets']==b['targets'],'test binary renamed or skipped')
        elif wave=='w2a':
            require(b['targets']==[crate],'grouped test binary not found')
        else:
            require(b['targets']==['fleet','monitoring','providers','services','spec_inventory','storage','subscriptions'],'bad inventory test binary set')
        old,new=({k:v['ignored'] for k,v in x['test_map'].items()} for x in (a,b))
        errors=[k for k in set(old)|set(new) if old.get(k)!=new.get(k)]
        require(not errors,'lost, changed or new tests '+str(sorted(errors)[:10]))
        digest=hashlib.sha256(json.dumps(old,sort_keys=True).encode()).hexdigest()
        print('MATCH',crate,a['sha'],b['sha'],'binaries',a['binaries'],b['binaries'],'tests',len(old),'ignored',sum(old.values()),'differences',len(errors),'build_s',a['build_seconds'],b['build_seconds'],'sha256',digest)
if __name__=='__main__':
    func,x,y,*crates=sys.argv[1:]
    require(bool(crates),'missing crate arguments')
    {'collect':collect,'compare':compare}[func](x,y,crates)
