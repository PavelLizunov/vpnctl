"""One entrance only. No restarts or reloads of sing-box."""
from pathlib import Path
import base64, hashlib, json, os, shutil, subprocess, sys, time
if not __debug__:
    raise SystemExit('handoff requires Python safety checks')
if __name__ == '__main__' and Path(__file__).absolute().parent != Path('/opt/kate-mobile/exclusive-v1'):
    raise SystemExit('only run the installed handoff')
sys.path.insert(0,str(Path(__file__).absolute().parent))
import distinct as d
n=d.n
if __name__=='__main__':os.umask(0o077)
unit='kate-mobile-monitor.service'
etc=Path('/etc/systemd/system')
over=etc/(unit+'.d')/'96-distinct.conf'
tmp=Path('/run/systemd/system')/(unit+'.d')/'99-handoff.conf'
previous='/opt/kate-mobile/current/kate-node.py'
candidate=Path(d.__file__)
backup=candidate.parent/'original'
new_start=f'{sys.executable} -B {candidate} monitor'
block=previous+' block'

def call(*args,timeout=27):
    return subprocess.check_output(['systemctl',*args],text=True,timeout=timeout,stderr=subprocess.DEVNULL).strip()

def prop(p,s=unit):
    return call('show','-p',p,'--value',s)

def write_new(path,content):
    path.parent.mkdir(parents=True,exist_ok=True,mode=0o755)
    with path.open('x') as out:
        out.write(content)
        out.flush()
        os.fchmod(out.fileno(),0o644)
        os.fsync(out.fileno())

def preflight(rollback):
    assert not tmp.exists() and over.exists()==rollback
    assert (str(candidate) if rollback else previous+' monitor') in prop('ExecStart')
    assert block in prop('ExecStopPost')
    states = ('active','inactive','failed') if rollback else ('active',)
    assert prop('ActiveState') in states
    assert prop('User')=='sing-box'
    assert prop('ActiveState','sing-box')=='active'
    if rollback:return
    backup.mkdir(mode=0o700,exist_ok=True)
    paths=[Path(prop('FragmentPath'))]+list(map(Path,prop('DropInPaths').split()))
    for p in paths:
        b=backup/p.name
        if not b.exists():shutil.copy2(p,b)
        assert b.read_bytes()==p.read_bytes()
    manifest=json.loads(Path('/opt/kate-mobile/releases/mobile-balance-20261223-5e9cb28bd2/manifest.json').read_text())
    assert all(hashlib.sha256((Path(previous).parent/f).read_bytes()).hexdigest()==v for f,v in manifest['next'].items())
    assert n.fresh(n.read(n.POOL))

def switch(rollback):
    if rollback:over.unlink()
    else:write_new(over,'[Service]\nExecStart=\nExecStart='+new_start+'\n')
    # Preserve the normal fail-closed guard on failure. Only an intentional,
    # clean stop during this restart may retain the existing selection.
    write_new(tmp,'''[Service]
ExecStopPost=
ExecStopPost=+/bin/sh -c 'if [ "$$SERVICE_RESULT" != success ]; then exec /opt/kate-mobile/current/kate-node.py block; fi'
''')
    try:
        call('daemon-reload')
        assert 'SERVICE_RESULT' in prop('ExecStopPost')
        assert (previous+' monitor' if rollback else new_start) in prop('ExecStart')
        call('restart',unit)
    finally:
        tmp.unlink(missing_ok=True)
        call('daemon-reload')
    assert block in prop('ExecStopPost') and 'SERVICE_RESULT' not in prop('ExecStopPost')
    assert prop('ActiveState')=='active'

def main(op):
    rollback=op=='rollback'
    preflight(rollback)
    if op=='prepare':
        print('previous settings saved')
        return
    assert op in ('enable','rollback')
    pid=prop('MainPID','sing-box')
    assert int(pid)>0
    before=n.active_for(n.read(n.POOL)['exits'])
    live=n.connected(set(before))
    assert live is not None
    if not rollback:
        assert d.policy_state().get('pending')
        subprocess.run(['runuser','-u','sing-box','--',sys.executable,'-B','-c',
                        'import sys; sys.path.insert(0,"/opt/kate-mobile/exclusive-v1"); import distinct as d; d.Monitor(); d.wiring(d.n.active_for(d.n.read(d.n.POOL)["exits"]))'],
                        check=True,timeout=7,capture_output=True)
    start=int(time.time())
    try:
        switch(rollback)
        for k in range(90):
            if n.STATUS.exists() and (rollback or d.RECENT.exists()):
                status=n.read(n.STATUS)
                if status.get('checked_at',0)>=start and status.get('active')=='balanced':break
            time.sleep(.25)
        else:raise RuntimeError('missing fresh observations')
        current=n.active_for(n.read(n.POOL)['exits'])
        assert pid==prop('MainPID','sing-box') and before.keys()==current.keys()
        changed=sum(current[k]!=before[k] for k in live)
        assert rollback or not changed or all(current[k] in (before[k],n.BLOCK) for k in live)
        print('restored' if rollback else 'prepared',len(current),'unchanged daemon, live',len(live),'live changed',changed,'closed',sum(t==n.BLOCK for t in current.values()))
    except BaseException:
        if not rollback and over.exists():
            switch(True)
        raise
if __name__=='__main__':main(sys.argv[1])
