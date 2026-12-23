#!/usr/bin/python3
"""Render, refresh, and gate Kate Mobile egresses on the entrance host."""
import collections
import contextlib
import fcntl
import grp
import hashlib
import ipaddress
import json
import os
import pathlib
import re
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

from balance import plan
from probe import expected_egress, parallel_checks

ROOT = pathlib.Path("/etc/kate-mobile")
POOL = ROOT / "pool.json"
LEGACY = ROOT / "policy.json"
LOCK = ROOT / "pool.lock"
STATUS = pathlib.Path("/run/kate-mobile-monitor/status.json")
CLASH = "http://127.0.0.1:9090"
CERT = pathlib.Path("/etc/byte-mobile/tls")
INBOUND = "vless-grpc-in"
SELECTOR = "kate-mobile-egress"
EMPTY = SELECTOR + "-empty"
IDLE_GRACE = 180
API_LIMIT = 8 * 1024 * 1024
BLOCK = "kate-mobile-unavailable"
PROBE_PORT = 19200
SOURCE_TTL = 240
INTERVAL = 15
OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


def read(path):
    return json.loads(path.read_bytes())


def atomic(path, payload, owner=None):
    with tempfile.NamedTemporaryFile(dir=path.parent, delete=False) as file:
        temp = pathlib.Path(file.name)
        try:
            if owner is not None:
                os.fchown(file.fileno(), 0, owner)
                os.fchmod(file.fileno(), 0o640)
            file.write(json.dumps(payload, separators=(",", ":")).encode() + b"\n")
            file.flush()
            os.fsync(file.fileno())
            os.replace(temp, path)
            directory = os.open(path.parent, os.O_DIRECTORY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
        finally:
            temp.unlink(missing_ok=True)


@contextlib.contextmanager
def lock():
    with LOCK.open("rb") as file:
        deadline = time.monotonic() + 4
        while True:
            try:
                fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise TimeoutError("pool update still in progress") from None
                time.sleep(0.1)
        yield


def validate(exits):
    if not isinstance(exits, list) or len(exits) > 64:
        raise ValueError("invalid candidate count")
    graph = {}
    for row in exits:
        outbound = row["outbound"]
        tag = outbound["tag"]
        if not re.fullmatch(r"kate-[0-9a-f]{24}", tag) or tag in graph:
            raise ValueError("invalid route identity")
        if not isinstance(row["name"], str) or len(row["name"]) > 100:
            raise ValueError("invalid egress metadata")
        expected_egress(row)
        if outbound["type"] in {"direct", "block", "selector", "urltest", "socks", "http"}:
            raise ValueError("unexpected egress type")
        host = outbound.get("server", "").lower().rstrip(".").strip("[]")
        try:
            literal = ipaddress.ip_address(host)
        except ValueError:
            if (not re.fullmatch(r"[a-z0-9.-]{1,253}", host) or "." not in host
                    or host.endswith((".localhost", ".local")) or host == CERT.name):
                raise ValueError("unexpected egress hostname") from None
        else:
            if not literal.is_global or literal.is_multicast:
                raise ValueError("unexpected egress address")
        graph[tag] = outbound.get("detour")
    for tag in graph:
        visited = set()
        while tag is not None:
            if tag in visited or tag not in graph:
                raise ValueError("invalid outbound chain")
            visited.add(tag)
            tag = graph[tag]


def probes(exits):
    return [{**row, "port": PROBE_PORT + index} for index, row in enumerate(exits)]


def tags_for(exits):
    return {row["outbound"]["tag"] for row in exits} | {BLOCK}


def slot_map(accounts):
    # Tags contain no account names. Each entrance orders its profiles independently.
    def key(name):
        return hashlib.sha256((str(CERT) + "|" + name).encode()).digest()

    return {name: f"{SELECTOR}-{index:04d}" for index, name in enumerate(sorted(accounts, key=key))}


def render(base, exits, legacy):
    validate(exits)
    experimental = base["experimental"]
    if experimental["clash_api"]["external_controller"] != "127.0.0.1:9090":
        raise ValueError("unexpected Clash API listener")
    # A cached selector choice bypasses the default before the first live probe.
    experimental.pop("cache_file", None)
    experimental["clash_api"].pop("cache_file", None)
    experimental["clash_api"].pop("store_selected", None)
    inbounds = base["inbounds"]
    route = base["route"]
    slots = {}
    managed_rules = []
    probe_rules = []
    if sum(i["tag"] == INBOUND for i in inbounds) > 1:
        raise ValueError("duplicate managed inbound")
    for inbound in list(inbounds):
        if inbound["tag"] != INBOUND:
            continue
        # Only vpnctld grants in the managed inbound may use the mobile pool.
        accounts = [user["name"] for user in inbound.get("users", [])]
        if not accounts:
            inbounds.remove(inbound)
            continue
        if any(not isinstance(name, str) or not name for name in accounts) or len(set(accounts)) != len(accounts):
            raise ValueError("invalid managed inbound accounts")
        tls = inbound["tls"]
        tls.pop("certificate", None)
        tls.pop("key", None)
        tls["certificate_path"] = str(CERT / "fullchain.pem")
        tls["key_path"] = str(CERT / "privkey.pem")
        slots = slot_map(accounts)
        managed_rules.extend(
            {"inbound": [INBOUND], "auth_user": [account], "action": "route", "outbound": slot}
            for account, slot in slots.items()
        )
        managed_rules.append({"inbound": [INBOUND], "action": "reject"})

    options = base["outbounds"]
    existing = {row["tag"] for row in options}
    if existing & tags_for(exits) or any(t.startswith(SELECTOR) for t in existing):
        raise ValueError("managed and pool routes overlap")
    listens = {row.get("listen_port") for row in inbounds}
    for row in probes(exits):
        outbound = row["outbound"]
        tag = outbound["tag"]
        if row["port"] in listens:
            raise ValueError("egress probe port overlaps managed listener")
        options.append(outbound)
        inbounds.append({"type": "socks", "tag": tag + "-probe", "listen": "127.0.0.1",
                         "listen_port": row["port"], "users": [legacy["probe_auth"]]})
        probe_rules.append({"inbound": [tag + "-probe"], "action": "route", "outbound": tag})
    # vpnctld emits resolve/reject rules for all users together. Leave the
    # whole guard prefix in place, including global and multi-inbound rules.
    # No earlier ordinary route may capture a Mobile account.
    rules = route["rules"]
    if managed_rules:
        guards = {"resolve", "reject", "sniff"}
        pos = next((i for i, rule in enumerate(rules)
                    if rule.get("action") not in guards), len(rules))
        for rule in rules[pos:]:
            scope = rule.get("inbound", [])
            if isinstance(scope, str):
                scope = [scope]
            if (rule.get("action") in guards and
                    (not scope or INBOUND in scope or rule.get("invert"))):
                raise ValueError("ambiguous guard after routing decision")
        rules[pos:pos] = managed_rules
    rules[:0] = probe_rules
    options.append({"type": "block", "tag": BLOCK})
    # The empty sentinel is never referenced by a user. It allows pool renewal
    # without starting unrequested inbounds when the last grant has gone.
    options.extend(
        {"type": "selector", "tag": slot, "outbounds": sorted(tags_for(exits)),
         "default": BLOCK, "interrupt_exist_connections": True}
        for slot in (list(slots.values()) or [EMPTY])
    )
    return base


class GenerationMismatch(ValueError):
    pass


def get_json(path):
    with OPENER.open(CLASH + path, timeout=1.5) as response:
        payload = response.read(API_LIMIT + 1)
    if len(payload) > API_LIMIT:
        raise ValueError("control response too large")
    obj = json.loads(payload)
    if not isinstance(obj, dict):
        raise ValueError("invalid control response")
    return obj


def selectors(exits=None):
    proxies = get_json("/proxies")["proxies"]
    managed = {k: v for k, v in proxies.items() if k.startswith(SELECTOR)}
    if not managed:
        raise GenerationMismatch("missing selector")
    valid = tags_for(exits) if exits is not None else None
    state = {}
    for key, proxy in managed.items():
        # Legacy names are accepted only to close a prior generation.
        if key == SELECTOR and valid is None:
            pass
        elif key == EMPTY:
            if len(managed) != 1:
                raise GenerationMismatch("unexpected empty selector")
        elif not re.fullmatch(SELECTOR + r"-[0-9]{4,}", key):
            raise GenerationMismatch("unexpected selector")
        if valid is not None and (set(proxy["all"]) != valid or proxy["now"] not in valid):
            raise GenerationMismatch("selector generation mismatch")
        state[key] = proxy["now"]
    return state


def active_for(exits):
    return selectors(exits)


def switch(current, desired, exits=None):
    if current.keys() != desired.keys():
        raise GenerationMismatch("selector set changed")
    if current == desired:
        return
    deadline = time.monotonic() + 2.5
    for slot, tag in desired.items():
        if current[slot] == tag:
            continue
        left = deadline - time.monotonic()
        if left <= 0:
            raise TimeoutError("selector deadline")
        request = urllib.request.Request(CLASH + "/proxies/" + slot,
                                         json.dumps({"name": tag}).encode(),
                                         {"Content-Type": "application/json"}, method="PUT")
        with OPENER.open(request, timeout=min(1.0, left)) as response:
            if response.status != 204:
                raise RuntimeError("selector rejected choice")
    if selectors(exits) != desired:
        raise GenerationMismatch("selection did not persist")


def block_all():
    current = selectors()
    switch(current, dict.fromkeys(current, BLOCK))


def block():
    for _ in range(2):
        try:
            with lock():
                block_all()
            return
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            time.sleep(0.25)
    # A fresh sing-box has only blocking defaults. Do not retain an unknown route.
    if subprocess.run(["systemctl", "is-active", "--quiet", "sing-box.service"],
                      timeout=4).returncode == 0:
        subprocess.run(["systemctl", "--no-block", "restart", "sing-box.service"],
                       timeout=4, check=True)


def check(exits):
    with tempfile.TemporaryDirectory(prefix="kate-check-") as work:
        base = pathlib.Path(work) / "base.json"
        merged = pathlib.Path(work) / "merged.json"
        with subprocess.Popen(
            ["/usr/bin/sing-box", "-D", "/var/lib/sing-box", "-C", "/etc/sing-box", "merge", str(base)],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        ) as proc:
            if proc.wait(timeout=10):
                raise ValueError("managed merge failed")
        atomic(merged, render(read(base), exits, read(LEGACY)))
        subprocess.run(["/usr/bin/sing-box", "check", "-c", str(merged)],
                       timeout=12, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def load_runtime(exits, action="reload-or-restart"):
    subprocess.run(["systemctl", action, "sing-box.service"], check=True, timeout=15)
    for _ in range(16):
        try:
            active_for(exits)
            return
        except (OSError, GenerationMismatch):
            time.sleep(0.5)
    raise GenerationMismatch("new selector did not load")


def apply(exits, seed=False):
    gid = grp.getgrnam("sing-box").gr_gid
    staged = read(POOL) if POOL.exists() else None
    if not staged or exits != staged["exits"]:
        check(exits)
    with lock():
        previous = read(POOL) if POOL.exists() else None
        if previous != staged and (not previous or exits != previous["exits"]):
            raise GenerationMismatch("concurrent pool update")
        if seed and previous is not None:
            raise ValueError("candidate already seeded")
        changed = not previous or exits != previous["exits"]
        generation = {"received_at": int(time.time()), "exits": exits}
        if not seed:
            try:
                active_for(exits)
                matching = True
            except GenerationMismatch:
                matching = False
            if changed or not matching:
                block_all()
                atomic(POOL, generation, gid)
                try:
                    load_runtime(exits)
                except (OSError, GenerationMismatch, subprocess.SubprocessError):
                    try:
                        load_runtime(exits, "restart")
                    except (OSError, GenerationMismatch, subprocess.SubprocessError):
                        if previous and all(row in exits for row in previous["exits"]):
                            atomic(POOL, previous, gid)
                            load_runtime(previous["exits"], "restart")
                        raise
                print("Candidate pool changed" if changed else "Recovered runtime pool", flush=True)
                return
        atomic(POOL, generation, gid)
        print("Candidate pool seeded" if seed else "Candidate pool renewed", flush=True)


def fresh(pool):
    return -15 <= time.time() - pool["received_at"] <= SOURCE_TTL


def notify(*values):
    address = os.environ.get("NOTIFY_SOCKET")
    if address:
        if address.startswith("@"):
            address = "\0" + address[1:]
        with socket.socket(socket.AF_UNIX, socket.SOCK_DGRAM) as sock:
            sock.sendto("\n".join(values).encode(), address)


def connected(slots):
    # The local API also carries destination metadata. Only retain slot membership.
    try:
        flows = get_json("/connections")["connections"]
        if flows is None:
            return set()
        if not isinstance(flows, list):
            return None
        found = set()
        for flow in flows:
            chain = flow["chains"] or []
            matched = slots.intersection(chain)
            if flow["metadata"].get("type") == "vless/" + INBOUND and not matched:
                return None
            found.update(matched)
        return found
    except (OSError, ValueError, TypeError, KeyError, AttributeError):
        return None


def targets(exits, results, previous):
    # A marginal path must pass twice before taking idle users back. During
    # startup or a full failure any newly verified route restores connectivity.
    passed = {tag for tag, ok in results.items() if ok}
    stable = (previous & passed) or passed
    groups = collections.defaultdict(list)
    for row in exits:
        tag = row["outbound"]["tag"]
        if tag in stable:
            groups[row["name"]].append(tag)
    return {name: sorted(tags) for name, tags in groups.items()}


def redistribute(exits, before, state, healthy, busy):
    if EMPTY in state:
        return {EMPTY: BLOCK}
    servers = {row["outbound"]["tag"]: row["name"] for row in exits}
    current = {}
    for slot, selected in state.items():
        prev = before.get(slot, BLOCK) if selected == BLOCK else selected
        choices = healthy.get(servers.get(prev), [])
        # Keep the same public exit after a single transport failure.
        current[slot] = prev if prev in choices else (choices[0] if choices else BLOCK)
    desired = plan(current, healthy, busy, str(CERT), BLOCK)
    available = {tag for tags in healthy.values() for tag in tags} or {BLOCK}
    if desired.keys() != state.keys() or not set(desired.values()) <= available:
        raise ValueError("invalid assignment")
    return desired


def report(exits, results, assignments, live):
    if not assignments or set(assignments.values()) == {BLOCK}:
        return {"active": BLOCK, "state": "no available exit or no grants"}
    count = collections.Counter(assignments.values())
    connected_count = collections.Counter(assignments[k] for k in (live or set()))
    routes = []
    for row in exits:
        tag = row["outbound"]["tag"]
        item = {"name": row["name"], "tag": tag, "type": row["outbound"]["type"],
                "passed": results[tag], "assigned": count[tag]}
        if live is not None:
            item["connected"] = connected_count[tag]
        routes.append(item)
    return {"active": "balanced", "checked_at": int(time.time()), "routes": routes}


def gate_failed(exits, failed):
    with lock():
        pool = read(POOL)
        if pool["exits"] != exits:
            return False
        state = active_for(exits)
        valid = fresh(pool)
        blocked = {k: BLOCK if v == failed or not valid else v for k, v in state.items()}
        switch(state, blocked, exits)
        return valid


class Monitor:
    def __init__(self):
        self.previous = set()
        self.seen = {}

    def activity(self, slots):
        now = time.monotonic()
        self.seen = {k: t for k, t in self.seen.items() if k in slots and now - t < IDLE_GRACE}
        live = connected(slots)
        if live is None:
            # Unknown load is not evidence that an account is idle.
            return slots
        self.seen.update(dict.fromkeys(live, now))
        return set(self.seen)

    def commit(self, exits, before, results, warm_busy=()):
        if set(results) != tags_for(exits) - {BLOCK}:
            raise GenerationMismatch("incomplete probe round")
        healthy = targets(exits, results, self.previous)
        with lock():
            pool = read(POOL)
            if pool["exits"] != exits:
                return None
            if not fresh(pool):
                block_all()
                return {"active": BLOCK, "state": "source expired"}
            state = active_for(exits)
            busy = self.activity(set(state)) | set(warm_busy).intersection(state)
            desired = redistribute(exits, before, state, healthy, busy)
            switch(state, desired, exits)
            if not fresh(pool):
                block_all()
                return {"active": BLOCK, "state": "source expired"}
        self.previous = {tag for tag, ok in results.items() if ok}
        return report(exits, results, desired, connected(set(desired)))

    def health_round(self):
        pool = read(POOL)
        exits = pool["exits"]
        before = active_for(exits)
        if not fresh(pool):
            with lock():
                if read(POOL) == pool:
                    block_all()
                    atomic(STATUS, {"active": BLOCK, "state": "source expired"})
            self.previous.clear()
            return
        self.activity(set(before))
        selected = set(before.values())
        rows = sorted(probes(exits), key=lambda row: row["outbound"]["tag"] not in selected)
        results = {}
        auth = read(LEGACY)["probe_auth"]
        for row, passed in parallel_checks(rows, auth):
            tag = row["outbound"]["tag"]
            results[tag] = passed
            if tag in selected and not passed and not gate_failed(exits, tag):
                self.previous.clear()
                atomic(STATUS, {"active": BLOCK, "state": "source changed or expired"})
                return
        status = self.commit(exits, before, results)
        if not status:
            self.previous.clear()
            status = {"active": BLOCK, "state": "source changed"}
        atomic(STATUS, status)


def monitor():
    service = Monitor()
    notify("READY=1", "WATCHDOG=1")
    while True:
        started = time.monotonic()
        try:
            service.health_round()
        except (OSError, ValueError, RuntimeError, KeyError, TypeError):
            # If closing all slots cannot be confirmed, let ExecStopPost recover.
            with lock():
                block_all()
            service.previous.clear()
            atomic(STATUS, {"active": BLOCK, "state": "monitor unavailable"})
            print("Egress proof unavailable", flush=True)
        notify("WATCHDOG=1")
        time.sleep(max(1, INTERVAL - (time.monotonic() - started)))


def main():
    mode, *args = sys.argv[1:]
    if mode in {"check", "apply", "seed"}:
        payload = sys.stdin.buffer.read(2 * 1024 * 1024 + 1)
        if len(payload) > 2 * 1024 * 1024:
            raise ValueError("candidate payload oversized")
        exits = json.loads(payload)["exits"]
        validate(exits)
        if mode == "check":
            check(exits)
            print(f"Validated {len(exits)} candidates", flush=True)
        else:
            apply(exits, seed=mode == "seed")
    elif mode == "render":
        destination, base = map(pathlib.Path, args)
        atomic(destination, render(read(base), read(POOL)["exits"], read(LEGACY)))
    elif mode == "monitor":
        monitor()
    elif mode == "block":
        block()
    else:
        raise ValueError("unknown operation")


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, RuntimeError, subprocess.SubprocessError) as error:
        print(f"Kate Mobile {sys.argv[1]} failed: {type(error).__name__}", file=sys.stderr)
        sys.exit(1)
