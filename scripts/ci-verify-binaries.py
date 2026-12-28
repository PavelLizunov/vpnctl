#!/usr/bin/env python3
"""Exercise the actual release executables on an AVX-less CPU and loopback."""

import hashlib
import json
import os
import pathlib
import socket
import subprocess
import tempfile
import time
import tomllib
import urllib.error
import urllib.request

root = pathlib.Path.cwd()
release = root / "target" / os.environ["BUILD_TARGET"] / "release"
version = tomllib.loads((root / "Cargo.toml").read_text())["workspace"]["package"]["version"]
sha = os.environ["VPNCTL_BUILD_SHA"]
expected = f"{version}+{sha[:7]}"
# A runtime override must never change the build identity.
override = "f" * 40 if sha[:7] != "fffffff" else "0" * 40
probe_env = {"PATH": os.environ["PATH"], "VPNCTL_BUILD_SHA": override}
cli_version = subprocess.check_output(
    [release / "vpnctl", "--version"], text=True, env=probe_env, timeout=20,
).strip()
if cli_version != f"vpnctl {expected}":
    raise SystemExit(f"CLI provenance mismatch: {cli_version}")
artifact = json.loads(subprocess.check_output(
    [release / "vpnctld", "--ha-artifact"], env=probe_env, timeout=20,
))
with (release / "vpnctld").open("rb") as daemon:
    digest = hashlib.file_digest(daemon, "sha256").hexdigest()
if artifact["build_sha"] != sha or artifact["executable_sha256"] != digest:
    raise SystemExit("Daemon artifact provenance mismatch")
print("Verified full daemon revision and executable digest")
# Hosted CPUs can hide nonportable C startup instructions. Require
# both entry points to run on an AVX-less CPU before publication.
for binary, wanted in (("vpnctl", f"vpnctl {expected}"), ("vpnctld", f"vpnctld {version}")):
    portable = subprocess.check_output(
        ["qemu-x86_64", "-cpu", "Nehalem", release / binary, "--version"],
        text=True, timeout=20,
    ).strip()
    if portable != wanted:
        raise SystemExit(f"Portable CPU provenance mismatch: {binary}")
print("AVX-less Nehalem daemon and CLI version checks passed")
# vpnctld --version is semver-only; health exposes its compiled SHA.
# All generated state stays outside the package and is removed here.
with tempfile.TemporaryDirectory(prefix="candidate-smoke-", dir=os.environ["RUNNER_TEMP"]) as temporary:
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    runtime_env = {
        **probe_env,
        "HOME": temporary,
        "XDG_DATA_HOME": temporary,
        "VPNCTLD_DEPLOY_KEY": str(pathlib.Path(temporary) / "deploy-key"),
        "VPNCTLD_BACKUP_DIR": str(pathlib.Path(temporary) / "backups"),
    }
    with open(pathlib.Path(temporary) / "daemon.log", "w") as log:
        process = subprocess.Popen(
            [release / "vpnctld", "--db", str(pathlib.Path(temporary) / "inventory.db"), "--addr", f"127.0.0.1:{port}"],
            env=runtime_env, stdout=log, stderr=log,
        )
        try:
            opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
            deadline = time.monotonic() + 20
            while True:
                if process.poll() is not None:
                    raise SystemExit("Candidate daemon exited before its health check")
                try:
                    with opener.open(f"http://127.0.0.1:{port}/api/v1/health", timeout=1) as response:
                        health = json.load(response)
                    break
                except (urllib.error.URLError, TimeoutError):
                    if time.monotonic() >= deadline:
                        raise SystemExit("Candidate daemon health check timed out")
                    time.sleep(0.2)
            if health != {"status": "ok", "version": version, "build": expected}:
                raise SystemExit("Daemon health provenance does not match candidate source")
        finally:
            process.terminate()
            try:
                result = process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
                raise SystemExit("Daemon did not drain after the loopback health check")
            if result != 0:
                raise SystemExit("Daemon failed graceful shutdown")
print(f"Verified daemon and CLI build: {expected}")
