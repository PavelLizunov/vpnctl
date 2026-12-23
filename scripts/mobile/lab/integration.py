"""Loopback-only sing-box test for the distinct TLS/gRPC egress monitor."""
from pathlib import Path
import contextlib, copy, hashlib, http.server, importlib.util, json, os, secrets, socket, ssl, subprocess, sys, tempfile, threading, time, uuid
from concurrent.futures import ThreadPoolExecutor

if not __debug__ or [name for _, name in socket.if_nameindex()] != ['lo']:
    raise SystemExit('Run lab/run inside a loopback-only network namespace')
root = Path(__file__).resolve().parents[1]
old = root / 'current'
sys.dont_write_bytecode = True

distinct = root / 'exclusive-v1' / 'distinct.py'
if not distinct.is_file():
    raise SystemExit('exclusive-v1/distinct.py is not ready')
dloader = importlib.util.spec_from_file_location('distinct', distinct)
d = importlib.util.module_from_spec(dloader)
sys.modules['distinct'] = d
dloader.loader.exec_module(d)
n = d.n
assert Path(n.__file__).resolve() == (old / 'kate-node.py').resolve()
assert issubclass(d.Monitor, n.Monitor)

bin = os.environ['SING_BOX']


def run(c, port):
    data = json.dumps(c).encode()
    ck = subprocess.run([bin, 'check', '-c', 'stdin'], input=data, capture_output=True, timeout=6)
    if ck.returncode:
        print(ck.stderr.decode()[-350:])
        raise RuntimeError('fixture check failed')
    p = subprocess.Popen([bin, 'run', '-c', 'stdin'], stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    p.stdin.write(data)
    p.stdin.close()
    for _ in range(120):
        if p.poll() is not None:
            print(p.stderr.read().decode()[-400:])
            raise RuntimeError('fixture did not start')
        try:
            with socket.create_connection(('127.0.0.1', port), timeout=.1):
                return p
        except OSError:
            time.sleep(.02)
    stop(p)
    raise RuntimeError('fixture not ready')


def stop(p):
    if p.poll() is None:
        p.terminate()
    try:
        p.wait(timeout=3)
    except subprocess.TimeoutExpired:
        p.kill()
        p.wait()


class Echo(http.server.BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        body = self.client_address[0].encode()
        self.send_response(200)
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        if self.path == '/hold':
            signalled.set()
            released.wait(timeout=60)
        self.wfile.write(body)


signalled = threading.Event()
released = threading.Event()

os.umask(0o077)
with tempfile.TemporaryDirectory() as work, contextlib.ExitStack() as cleanup:
    work = Path(work)
    n.CERT = work
    n.POOL = work / 'pool.json'
    n.LOCK = work / 'pool.lock'
    n.STATUS = work / 'status.json'
    n.LEGACY = work / 'legacy.json'
    n.LOCK.touch()
    d.CONFIG = work / 'config.json'
    d.POLICY = work / 'policy.json'
    d.RECENT = work / 'recent.json'

    cert = str(work / 'fullchain.pem')
    pk = str(work / 'privkey.pem')
    subprocess.run(['openssl', 'req', '-x509', '-days', '1', '-newkey', 'rsa:2048', '-keyout', pk, '-out', cert, '-nodes', '-subj', '/CN=localhost', '-addext', 'subjectAltName=IP:127.0.0.1,DNS:localhost'], capture_output=True, check=True)
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, pk)
    httpd = http.server.ThreadingHTTPServer(('127.0.0.1', 19443), Echo)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    cleanup.callback(httpd.server_close)
    cleanup.callback(httpd.shutdown)

    log = {'level': 'fatal'}
    dest = '127.0.0.1'
    tls = dict(enabled=True, alpn=['h2'])
    grpc = dict(type='grpc', service_name='fixture')
    # Three physical exits: A has two transports, B and C one each.
    specs = [
        ('A', '127.0.0.2', '1.1.1.2'),
        ('A', '127.0.0.2', '1.1.1.2'),
        ('B', '127.0.0.3', '1.1.1.3'),
        ('C', '127.0.0.4', '1.1.1.4'),
    ]
    exits = []
    upstream = []
    tag_egress = {}
    for i, (phys, egress, expected) in enumerate(specs):
        key = str(uuid.uuid4())
        tag = 'kate-' + format(i + 1, '024x')
        exits.append({'outbound': dict(type='vless', tag=tag, server='lab.example.test', server_port=20200 + i, uuid=key),
                      'name': 'edge-' + phys + '-' + str(i + 1), 'expected_ips': [expected]})
        tag_egress[tag] = egress
        upstream.append({'log': log,
                         'inbounds': [dict(type='vless', tag='source', listen=dest, listen_port=20200 + i, users=[dict(name='trial', uuid=key)])],
                         'outbounds': [dict(type='direct', tag='egress', inet4_bind_address=egress)]})

    A = d.physical(exits[0])
    assert d.physical(exits[1]) == A
    B = d.physical(exits[2])
    C = d.physical(exits[3])
    assert len({A, B, C}) == 3 and n.BLOCK not in {A, B, C}
    ip = {A: '127.0.0.2', B: '127.0.0.3', C: '127.0.0.4'}

    allow = {
        'fallback': [A, B],
        'single-c': [C],
        'single-b': [B],
        'prefer-b': [B, A],
        'c-with-b': [C, B],
        'only-a': [A],
        'b-first-multi': [B, C, A],
    }
    names = list(allow) + ['unknown-new']
    users = [dict(name=name, uuid=str(uuid.uuid4())) for name in names]
    auth = dict(username='probe', password=secrets.token_hex(12))
    legacy = {'probe_auth': auth}
    n.atomic(n.LEGACY, legacy)
    front = dict(type='vless', listen=dest, listen_port=19100, tag=n.INBOUND, users=users, transport=grpc, tls=tls.copy())
    source = {'log': log, 'experimental': {'clash_api': {'external_controller': '127.0.0.1:9090'}},
              'inbounds': [front], 'outbounds': [dict(type='block', tag='closed')],
              'route': {'rules': [], 'final': 'closed'}}

    def start(i):
        p = run(upstream[i], 20200 + i)
        cleanup.callback(stop, p)
        return p

    ps = [start(i) for i in range(len(exits))]
    inbits = n.render(copy.deepcopy(source), copy.deepcopy(exits), legacy)
    # The isolated lab has no public IPs, patch only synthetic egress hosts after validation.
    for o in inbits['outbounds']:
        if o['type'] == 'vless':
            o['server'] = dest
    assert not any(o['type'] == 'direct' for o in inbits['outbounds'])
    blocked_out = [o for o in inbits['outbounds'] if o['tag'] == n.BLOCK]
    assert len(blocked_out) == 1 and blocked_out[0]['type'] == 'block'
    n.atomic(d.CONFIG, inbits)
    main = run(inbits, 9090)
    cleanup.callback(stop, main)

    client = {'log': log, 'inbounds': [], 'outbounds': [], 'route': {'rules': []}}
    for i, user in enumerate(users):
        ctag = 'in-' + str(i)
        otag = 'out-' + str(i)
        client['inbounds'].append(dict(type='socks', tag=ctag, listen=dest, listen_port=21000 + i))
        client['outbounds'].append(dict(type='vless', tag=otag, server=dest, server_port=19100, uuid=user['uuid'],
                                        transport=grpc, tls=dict(**tls, server_name='localhost', certificate_path=cert)))
        client['route']['rules'].append(dict(inbound=[ctag], action='route', outbound=otag))
    cli = run(client, 21000)
    cleanup.callback(stop, cli)

    def request(port, path='/', probe=False):
        hold = path == '/hold'
        cmd = ['curl', '-q', '-fsS', '--noproxy', '', '--max-time', '40' if hold else '3',
               '--config', '-', '--cacert', cert, '--proxy', 'socks5h://127.0.0.1:' + str(port),
               'https://127.0.0.1:19443' + path]
        options = ('proxy-user = "probe:' + auth['password'] + '"\n').encode() if probe else b''
        try:
            r = subprocess.run(cmd, input=options, capture_output=True, timeout=42 if hold else 14)
        except subprocess.TimeoutExpired:
            return None
        return r.stdout.decode().strip() if r.returncode == 0 else None

    index = {name: i for i, name in enumerate(names)}

    def call(name):
        return request(21000 + index[name])

    def readout():
        with ThreadPoolExecutor(max_workers=len(names)) as pool:
            values = list(pool.map(call, names))
        return dict(zip(names, values))

    def expect(wanted):
        got = readout()
        for name, value in wanted.items():
            assert got[name] == value, (name, got[name], value)
        return got

    def check(rows, used_auth):
        assert used_auth == auth
        def one(row):
            try:
                return request(row['port'], probe=True) == tag_egress[row['outbound']['tag']]
            except (OSError, subprocess.SubprocessError):
                return False
        with ThreadPoolExecutor(max_workers=min(len(rows) or 1, 16)) as pool:
            work = [pool.submit(one, row) for row in rows]
            for row, future in zip(rows, work):
                yield row, future.result()

    n.parallel_checks = check

    revision = [0]

    def publish(assignments):
        revision[0] += 1
        eligible = sorted({server for servers in assignments.values() for server in servers})
        assert n.BLOCK not in eligible and all(n.BLOCK not in servers for servers in assignments.values())
        policy = {
            'version': 1,
            'revision': hashlib.sha256(('distinct-lab-%d' % revision[0]).encode()).hexdigest()[:32],
            'eligible': eligible,
            'allow': {d.account(name): list(servers) for name, servers in assignments.items()},
            'drain': {},
        }
        n.atomic(d.POLICY, policy)
        return policy

    baseline = {
        'fallback': ip[A],
        'single-c': ip[C],
        'single-b': ip[B],
        'prefer-b': ip[B],
        'c-with-b': ip[C],
        'only-a': ip[A],
        'b-first-multi': ip[B],
        'unknown-new': None,
    }

    n.atomic(n.POOL, dict(received_at=int(time.time()), exits=exits))
    publish(allow)
    assert set(readout().values()) == {None}
    monitor = d.Monitor()
    monitor.health_round()
    expect(baseline)
    assert all(ok for _, ok in check(n.probes(exits), auth))

    # One transport of A fails: physical A remains usable, no fallback or block.
    stop(ps[0])
    monitor.health_round()
    expect(baseline)

    # All transports of A fail while an unrelated C stream stays open.
    signalled.clear()
    released.clear()
    slots = n.slot_map(names)
    with ThreadPoolExecutor(1) as held_pool:
        held = held_pool.submit(request, 21000 + index['single-c'], '/hold')
        try:
            assert signalled.wait(5)
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                live = n.connected(set(slots.values()))
                if live and slots['single-c'] in live:
                    break
                time.sleep(.05)
            else:
                raise AssertionError('held flow is not visible')
            stop(ps[1])
            monitor.health_round()
            a_down = dict(baseline)
            a_down['fallback'] = ip[B]
            a_down['only-a'] = None
            expect(a_down)

            ps[0] = start(0)
            ps[1] = start(1)
            monitor.health_round()
            monitor.health_round()
            expect(baseline)
        finally:
            released.set()
        assert held.result(timeout=20) == ip[C]

    # C without a backup blocks only its single-profile account; the other falls back.
    stop(ps[3])
    monitor.health_round()
    c_down = dict(baseline)
    c_down['single-c'] = None
    c_down['c-with-b'] = ip[B]
    expect(c_down)
    ps[3] = start(3)
    monitor.health_round()
    monitor.health_round()
    expect(baseline)

    # B failure exercises single, two-step, and priority fallbacks.
    stop(ps[2])
    monitor.health_round()
    b_down = dict(baseline)
    b_down['single-b'] = None
    b_down['prefer-b'] = ip[A]
    b_down['b-first-multi'] = ip[C]
    expect(b_down)
    ps[2] = start(2)
    monitor.health_round()
    monitor.health_round()
    expect(baseline)

    # A profile unknown to the policy is blocked until explicitly allowed.
    updated = dict(allow)
    updated['unknown-new'] = [B]
    publish(updated)
    monitor.health_round()
    monitor.health_round()
    baseline['unknown-new'] = ip[B]
    expect(baseline)

    # Expired source catalog blocks every profile without a direct exit.
    n.atomic(n.POOL, dict(received_at=int(time.time()) - 300, exits=exits))
    monitor.health_round()
    assert set(readout().values()) == {None}
    assert set(n.active_for(exits).values()) == {n.BLOCK}

    print('PASS distinct policy, 3 physical exits, 2 transports, TLS/gRPC, fallbacks, selective blocks, unknown profile, long stream, recovery, stale catalog')
