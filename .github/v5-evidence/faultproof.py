"""Run one controlled regression at a time on an isolated detached SHA. Do not emit payloads."""
import argparse, json, os, pathlib, re, subprocess, time
P=pathlib.Path
CASES=json.loads(P(__file__).with_name('cases.json').read_text())
def require(ok,why):
    if not ok:raise RuntimeError(why)
def git(*args):
    return subprocess.check_output(['git',*args],text=True).strip()
def parse_name(ref):
    location,name=ref.split('::',1)
    path=P(location.split(':')[0])
    pkg='vpnctl-'+path.parts[1]
    if path.parts[2]=='src':
        module='sqlite' if path.name=='tests.rs' else path.stem
        return (pkg,'lib',module+'::tests::'+name,path)
    if path.exists():return (pkg,path.stem,name,path)
    moved=list(path.parent.glob('*/'+path.name))
    require(len(moved)==1,'cannot identify test file '+str(path))
    new=moved[0]
    return (pkg,new.parent.name,new.stem+'::'+name,new)
def first_fingerprint():
    spec=P('crates/protocols/tests/protocols/spec_turnrelay.rs').read_text()
    found=re.findall(r'const FINGERPRINT: &str = "([a-f0-9]{64})";',spec)
    require(len(found)==1 and found[0]!='ab'*32,'expected two distinct fingerprint fixtures')
    return found[0]
def reason(case,name,path,text,original):
    test=name.split('::')[-1]
    loc=re.search(r"panicked at (?:[^\n]*?/)?"+re.escape(str(path))+r":(\d+):\d+:",text)
    require(loc,case+' wrong panic site '+name)
    lineno=int(loc[1])
    lines=path.read_text().splitlines()
    fn=next((re.search(r'\bfn (\w+)\s*\(',line)[1] for line in lines[lineno-1::-1] if re.search(r'\bfn (\w+)\s*\(',line)),None)
    require(fn==test,case+' unexpected function '+str(fn)+' for '+test)
    excerpt=text[loc.end():].split('stack backtrace:')[0]
    # Only the expected assertion is accepted. Panic from unwrap, I/O or a setup error is not evidence.
    require(not re.search(r'called .*unwrap\(\)|called .*expect\(|timed out|no such file|unable to open',excerpt,re.I),case+' setup error '+name)
    markers={
        'DEL-01':('Weak','Strong'), 'DEL-02':('entropy_bytes: 12','entropy_bytes: 16'),
        'DEL-03':('443','8443'), 'DEL-04':('0','8443'), 'DEL-05':('grpc','ws'),
        'DEL-06':('security=none','security=tls'), 'DEL-07':('/bad/',),
        'DEL-08':(('assertion failed',) if original else (('set_empty=false',) if test.startswith('server_inbound') else ('missing vlessws.domain',))),
        'DEL-09':('-0','-1'), 'DEL-10':('connections','4') if not original else ('4','2'),
        'DEL-11':('turnrelay.udp=',), 'DEL-12':(('assertion failed',) if original else ()),
        'DEL-13':('is_err()',), 'DEL-14':(('is_err()',) if original else ('a rotated exit password',)),
        'DEL-15':('8443','443'), 'DEL-16':('expected AlreadyExists',), 'DEL-17':('expected AlreadyExists',),
        'DEL-18':(('PRIV1','PRIV2') if original else ('did not overwrite',)),
        'DEL-19':(('None','Some') if original else ('fingerprint update did not persist',)),
        'DEL-20':('bug.invalid','None'), 'DEL-21':('None','Some'), 'DEL-22':('None','Some'),
        'DEL-23':('empty database','0','1'), 'DEL-24':('vless+reality','[]')
    }
    if case=='DEL-12' and not original:
        require(re.search(r'[A-F0-9]{64}',excerpt),case+' not uppercase fingerprint')
    if case=='LINK-01':
        markers[case]=(first_fingerprint(),'ab'*32,'assertion','failed')
        require('profile["server_fingerprint"]' in lines[lineno-1],'unexpected link assertion')
    require(all(x in excerpt for x in markers[case]),case+' unexpected assertion in '+name+' at '+str(lineno))
    return lineno
def execute(references,case=None,original=False):
    items=[parse_name(x) for x in references]
    pkg,binary,_,_=items[0]
    require(all((x[0],x[1])==(pkg,binary) for x in items),'mismatched test binary')
    names=[x[2] for x in items]
    target=['--lib'] if binary=='lib' else ['--test',binary]
    cmd=['cargo','test','--locked','-p',pkg,*target,'--','--exact',*names,'--test-threads=1','--format=pretty','--color=never']
    r=subprocess.run(cmd,capture_output=True,text=True,timeout=1200)
    log=r.stdout+'\n'+r.stderr
    matches=re.findall(r'^test ([\w:]+) \.\.\. (ok|FAILED|ignored)\s*$',log,re.M)
    expected='FAILED' if case else 'ok'
    if (r.returncode!=(101 if case else 0) or sorted(matches)!=sorted((n,expected) for n in names)):
        print('INVALID',case,pkg,binary,names,'exit',r.returncode,'matches',matches,flush=True)
        for l in log.splitlines():
            if re.match(r'(error\[|error: (?:could not|failed to|no test)|\s*-->|test result: |running \d+ tests?)',l):print(l[:140])
        raise RuntimeError('wrong test, exit status, count, or build error')
    if case:
        lines=[]
        for _,_,name,path in items:
            section=log.split('---- '+name+' stdout ----')[-1].split('\n---- ')[0]
            loc=reason(case,name,path,section,original)
            lines.append(name+'@'+str(loc))
        print('REJECT',case,'source' if original else 'retained',pkg,binary,','.join(lines),'exit=101',flush=True)
def check_clean(sha):
    require(git('rev-parse','HEAD')==sha and not git('branch','--show-current'),'incorrect SHA or attached HEAD')
    require(not git('status','--porcelain','--untracked-files=no'),'tracked files changed')
def check_case(r,after,orig):
    ident=r['group_id']
    refs=r['mutation_catcher_after' if after else 'mutation_catcher_before'].split('; ')
    path=P(r['production_file'])
    before=path.read_bytes()
    a,b=r['mutation_old'].encode(),r['mutation_new'].encode()
    require(before.count(a)==1 and a!=b,'mutation not unique: '+ident)
    targets=[(refs,False)]
    if orig: targets.append(([r['source_tests']],True))
    for names,_ in targets:execute(names)
    def stamp():
        if ident=='DEL-23':
            # SQLx hashes migrations at expansion. Ensure the macro runs again on both transitions.
            macro=P('crates/inventory/src/sqlite/base.rs')
            require('sqlx::migrate!' in macro.read_text(),'missing migration macro')
            macro.touch()
    try:
        path.write_bytes(before.replace(a,b,1))
        stamp()
        require(git('diff','--name-only')==str(path),'unrelated modification')
        for names,is_orig in targets:execute(names,ident,is_orig)
    finally:
        path.write_bytes(before)
        stamp()
    require(path.read_bytes()==before,'failed restoration')
    for names,_ in targets:execute(names)
    print('PASS',ident,'clean=0 restored=0',flush=True)
def run():
    p=argparse.ArgumentParser()
    p.add_argument('sha')
    p.add_argument('--after',action='store_true',help='use final names for protocol tests')
    p.add_argument('--originals',action='store_true',help='prove each old test also caught the corresponding fault')
    p.add_argument('--cases',type=int,nargs='+')
    p.add_argument('--dry',action='store_true')
    args=p.parse_args()
    os.environ.update(CARGO_TERM_COLOR='never',RUST_BACKTRACE='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_INCREMENTAL='1')
    chosen=[r for i,r in enumerate(CASES,1) if not args.cases or i in args.cases]
    require(len(chosen)==(len(args.cases) if args.cases else 24),'wrong case count')
    original_count=len(chosen)
    if args.after and original_count==24:
        require(all(r['group_id']!='LINK-01' for r in chosen),'duplicate link case')
        require(not args.originals,'extra fingerprint case has only a retained test')
        chosen.append({
            'group_id':'LINK-01',
            'production_file':'crates/protocols/src/turnrelay.rs',
            'mutation_old':'"server_fingerprint": fingerprint,',
            'mutation_new':'"server_fingerprint": "'+first_fingerprint()+'",',
            'mutation_catcher_after':'crates/protocols/tests/spec_turnrelay.rs::share_link_is_url_safe_json_and_byte_stable',
        })
    for r in chosen:
        require(P(r['production_file']).read_text().count(r['mutation_old'])==1,r['group_id']+' invalid line')
        refs=r['mutation_catcher_after' if args.after else 'mutation_catcher_before'].split('; ')
        if args.originals:refs.append(r['source_tests'])
        for ref in refs:
            _,_,name,path=parse_name(ref)
            require('fn '+name.split('::')[-1]+'(' in path.read_text(),'missing '+name)
    if args.dry:return print('verified references',len(chosen))
    check_clean(args.sha)
    print('START',args.sha,'cases',len(chosen),'after',args.after,'originals',args.originals,subprocess.check_output(['rustc','-V'],text=True).strip(),flush=True)
    failed=[]
    for r in chosen:
        start=time.monotonic()
        try:check_case(r,args.after,args.originals)
        except (RuntimeError,subprocess.TimeoutExpired) as e:
            print('INVALID',r['group_id'],str(e)[:200],flush=True)
            failed.append(r['group_id'])
        check_clean(args.sha)
        print('TIME',r['group_id'],round(time.monotonic()-start,2),flush=True)
    require(not failed,'invalid: '+','.join(failed))
    print('PROVEN',original_count,'clean=0 mutant=101 restored=0',args.sha)
    if len(chosen)>original_count:
        print('PROVEN_EXTRA LINK-01 clean=0 mutant=101 restored=0',args.sha)
if __name__=='__main__':run()
