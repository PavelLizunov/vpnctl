"""Time real libtest binaries, excluding the build. All fixtures are loopback-only."""
import json, os, re, statistics, subprocess, sys, time
from lists import require, run, get_list
sha,side=sys.argv[1:]
require(run('git','rev-parse','HEAD').strip()==sha and not run('git','branch','--show-current').strip(),'wrong revision')
require(not run('git','status','--porcelain','--untracked-files=no'),'dirty checkout')
os.environ.update(CARGO_TERM_COLOR='never',RUST_BACKTRACE='0',CARGO_PROFILE_TEST_DEBUG='0',CARGO_INCREMENTAL='0')
print('SAMPLE',sha,side,run('rustc','-V').strip(),flush=True)
def locate(pkg,bin):
    target=['--lib'] if bin=='vpnctld' else ['--test',bin]
    raw=run('cargo','test','--locked','-p',pkg,*target,'--no-run','--message-format=json')
    paths=[x['executable'] for x in map(json.loads,raw.splitlines()) if x.get('executable') and x['profile']['test'] and x['target']['name']==bin]
    require(len(paths)==1,'no exact test executable '+bin)
    return paths[0]
def measure(binary,label,names,repeats,threads=4):
    available=get_list(run(binary,'--list'))
    require(len(names)==len(set(names)) and set(names)<=set(available),'missing cases '+label)
    times=[]
    for i in range(repeats+1):
        t=time.monotonic()
        text=run(binary,'--exact',*names,'--test-threads='+str(threads),'--color=never','--format=pretty')
        if i: times.append(round(time.monotonic()-t,4))
        passed=re.findall(r'^test ([\w:]+) \.\.\. ok$',text,re.M)
        require(sorted(passed)==sorted(names),'different tests ran '+label)
    print('MEASURE',sha,side,label,'tests',len(names),'repeats',repeats,'median_s',statistics.median(times),'min_s',min(times),'max_s',max(times),flush=True)
require(side in ['before','after'],'side')
after=side=='after'
boost=locate('vpnctl-boosty-bridge','sync_integration')
flows=['build_client_prefers_bearer_flow_when_both_creds_set','build_client_uses_refresh_flow_when_only_refresh_creds_set','hung_server_times_out_instead_of_hanging_forever']
flows+=['bearer_client_times_out_on_a_silent_roster','refresh_client_times_out_on_a_silent_token_endpoint'] if after else ['build_bearer_and_refresh_client_constructors']
measure(boost,'boosty_roster_timeout',[flows[2]],3,1)
if after: measure(boost,'boosty_all_paths_stress',flows,20,5)
adapter=locate('vpnctld','cheburcheck_adapter_spec')
for case in ['stalled_lookup_times_out_without_starting_a_probe','stalled_probe_times_out_and_keeps_list_and_partial_reports']:
    measure(adapter,case,['spec::'+case],3)
    if after: measure(adapter,case+'_stress',['spec::'+case],20)
admin=locate('vpnctld','vpnctld')
cases=[x for x in get_list(run(admin,'--list')) if '::existing_key_spec_tests::spec::' in x]
require(len(cases)==34,'expected 34 existing-key tests, got '+str(len(cases)))
measure(admin,'existing_key',cases,3,8)
require(not run('git','status','--porcelain','--untracked-files=no'),'dirty checkout after measuring')
