"""Run fixed read-only measurements in parallel, without files on the node."""

import sys

try:
    import json
    import os
    import selectors
    import signal
    import subprocess
    import time
except ImportError:
    print("unsupported")
    sys.exit(0)


# Leave space for JSON escaping and the HA bridge's base64 envelope. A
# measurement that needs the ordinary per-command allowance is read separately.
LIMIT = 12 * 1024 * 1024
DEADLINE = 8


def stop(proc):
    # Each reader has its own session. Stop only this measurement and its
    # subprocesses, before reaping the process group leader.
    try:
        os.killpg(proc.pid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.stdout.close()
    try:
        proc.wait(timeout=0.25)
    except subprocess.TimeoutExpired:
        pass


def measure(commands):
    finished = []
    results = {name: "failed" for name in commands}
    end = time.monotonic() + DEADLINE
    with selectors.DefaultSelector() as polls:
        for name, command in commands.items():
            try:
                proc = subprocess.Popen(
                    ["/bin/sh", "-c", command], start_new_session=True,
                    stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                    stderr=subprocess.DEVNULL,
                )
            except OSError:
                continue
            polls.register(proc.stdout, selectors.EVENT_READ, (name, proc, bytearray()))

        while polls.get_map() and time.monotonic() < end:
            for key, _ in polls.select(max(0, end - time.monotonic())):
                name, proc, data = key.data
                chunk = os.read(key.fd, 65536)
                if chunk:
                    data.extend(chunk)
                    if len(data) <= LIMIT:
                        continue
                    polls.unregister(key.fileobj)
                    stop(proc)
                    results[name] = "separate"
                else:
                    polls.unregister(key.fileobj)
                    proc.stdout.close()
                    # EOF need not mean exit: a reader may have closed its
                    # stdout early. Reap it after draining all other pipes.
                    finished.append((name, proc, data, time.monotonic()))

        for key in list(polls.get_map().values()):
            stop(key.data[1])
    for name, proc, data, captured in finished:
        try:
            if proc.wait(timeout=max(0, end - time.monotonic())) == 0:
                value = {"ok": {"raw": data.decode("utf-8"), "wait_ms": 0}}
                encoded = json.dumps(value, ensure_ascii=False).encode("utf-8")
                if len(encoded) <= LIMIT:
                    results[name] = value
                else:
                    results[name] = "separate"
        except UnicodeDecodeError:
            pass
        except subprocess.TimeoutExpired:
            stop(proc)
    # Only send elapsed time, never depend on clock agreement with the node.
    now = time.monotonic()
    for name, _, _, captured in finished:
        if isinstance(results[name], dict):
            results[name]["ok"]["wait_ms"] = int((now - captured) * 1000)
    return results


sources = dict(zip(("clash", "stats", "mobile"), sys.argv[1:]))
report = measure(sources)
sys.stdout.buffer.write(json.dumps(report, ensure_ascii=False).encode("utf-8"))
