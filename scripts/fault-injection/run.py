#!/usr/bin/env python3
"""Break one protection at a time and record which retained tests notice.

DO NOT MERGE. Usage: run.py SHARD SHARDS
"""
import json
import pathlib
import re
import subprocess
import sys

HERE = pathlib.Path(__file__).parent
ROOT = HERE.parents[1]
shard, shards = int(sys.argv[1]), int(sys.argv[2])
faults = json.loads((HERE / "faults.json").read_text())[shard::shards]
CMD = ["cargo", "test", "--workspace", "--all-targets", "--no-fail-fast"]


def run():
    p = subprocess.run(CMD, cwd=ROOT, text=True, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=2400)
    failed = sorted(set(re.findall(r"^test (\S+) \.\.\. FAILED", p.stdout, re.M)))
    passed = len(re.findall(r"^test .* \.\.\. ok$", p.stdout, re.M))
    broken = "could not compile" in p.stdout
    return p, failed, passed, broken


results = []
p, failed, passed, broken = run()
print("BASELINE", p.returncode, "passed", passed, "failed", failed, flush=True)
if p.returncode:
    print(p.stdout[-8000:])
    sys.exit(1)
for x in faults:
    path = ROOT / x["file"]
    before = path.read_text()
    text = before
    for old, new in [[x["old"], x["new"]], *x.get("also", [])]:
        assert old in text, (x["id"], old)
        text = text.replace(old, new)
    path.write_text(text)
    try:
        p, failed, passed, broken = run()
    finally:
        path.write_text(before)
    status = "INVALID" if broken else "CAUGHT" if failed else "ESCAPED" if p.returncode == 0 else "UNCLEAR"
    results.append({"id": x["id"], "what": x["what"], "file": x["file"], "status": status, "tests": failed, "passed": passed, "why": re.findall(r"^thread '([^']+)'.* panicked at (.*(?:\n.*){1,2})", p.stdout, re.M)[:6]})
    print("RESULT", json.dumps(results[-1]), flush=True)
    if status in ("INVALID", "UNCLEAR"):
        print("\n".join(l for l in p.stdout.splitlines() if re.match(r"error|warning: unused| +-->", l))[:3000], flush=True)
        print(p.stdout[-1500:], flush=True)
