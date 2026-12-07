#!/usr/bin/env python3
"""vpnctl protocol-assurance external runner.

Reads one non-secret target request on stdin. Probe credentials come from
private templates under CONFIG_DIR. Emits exactly one compact JSON result and
never prints client config or subprocess output.
"""

import hashlib
import json
import os
import re
import selectors
import socket
import stat
import subprocess
import sys
import tempfile
import time
from ipaddress import IPv4Address
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

CONFIG_DIR = Path(os.environ.get("VPNCTL_ASSURANCE_CONFIG_DIR", "/etc/vpnctl/protocol-assurance.d"))
SING_BOX = os.environ.get("VPNCTL_ASSURANCE_SING_BOX", "/usr/local/libexec/vpnctl/sing-box")
XRAY = os.environ.get("VPNCTL_ASSURANCE_XRAY", "/usr/local/libexec/vpnctl/xray")
CHECK_URL = os.environ.get("VPNCTL_ASSURANCE_CHECK_URL", "https://cp.cloudflare.com/generate_204")
SAFE_ENV = {"PATH": "/usr/local/bin:/usr/bin:/bin", "HOME": "/nonexistent", "LANG": "C", "LC_ALL": "C"}
START_TIMEOUT = 3.0
TRANSFER_TIMEOUT = 15.0
CLIENT_ROUTE_TIMEOUT = 27.0
HELPER_REQUEST_LIMIT = 65536
HELPER_OUTPUT_LIMIT = 4096
PROTOCOL_RE = re.compile(r"^[a-z0-9][a-z0-9+_-]{0,63}$")


def emit(stage, state, code=None, latency=None, client="external-runner"):
    result = {
        "stage": stage,
        "state": state,
        "latency_ms": latency,
        "failure_code": code,
        "client_kind": client,
    }
    print(json.dumps(result, separators=(",", ":")))


def fail(code, stage="handshake"):
    emit(stage, "blocked", code)
    raise SystemExit(0)


def load_request():
    raw = sys.stdin.buffer.read(65537)
    if not raw or len(raw) > 65536:
        fail("request_invalid", "render")
    try:
        request = json.loads(raw)
    except (ValueError, RecursionError):
        fail("request_invalid", "render")
    if not isinstance(request, dict):
        fail("request_invalid", "render")
    server = request.get("server")
    protocol = request.get("protocol")
    if not isinstance(server, str) or not server or len(server) > 255:
        fail("request_invalid", "render")
    if not isinstance(protocol, str) or not PROTOCOL_RE.fullmatch(protocol):
        fail("request_invalid", "render")
    return server, protocol, request.get("ports")


def trusted_config_dir():
    try:
        info = CONFIG_DIR.lstat()
    except OSError:
        fail("probe_config_missing", "client_import")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISDIR(info.st_mode):
        fail("probe_config_unsafe", "client_import")
    if info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) != 0o700:
        fail("probe_config_unsafe", "client_import")


def trusted_file(path):
    try:
        info = path.lstat()
    except OSError:
        fail("probe_config_missing", "client_import")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        fail("probe_config_unsafe", "client_import")
    if info.st_uid != os.geteuid() or info.st_mode & 0o077:
        fail("probe_config_unsafe", "client_import")


def replace_port(value, port):
    if isinstance(value, dict):
        return {key: replace_port(item, port) for key, item in value.items()}
    if isinstance(value, list):
        return [replace_port(item, port) for item in value]
    if value == "__PORT__":
        return port
    return value


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def stop_process(process):
    if process.poll() is not None:
        return
    try:
        process.terminate()
        process.wait(timeout=2)
    except (ProcessLookupError, subprocess.TimeoutExpired):
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=2)
        except subprocess.TimeoutExpired:
            pass


def trusted_engine(path):
    path = Path(path)
    if not path.is_absolute():
        fail("probe_engine_unsafe", "client_import")
    try:
        info = path.lstat()
    except OSError:
        fail("probe_engine_missing", "client_import")
    if stat.S_ISLNK(info.st_mode) or not stat.S_ISREG(info.st_mode):
        fail("probe_engine_unsafe", "client_import")
    if info.st_uid not in (0, os.geteuid()) or info.st_mode & 0o022 or not info.st_mode & 0o111:
        fail("probe_engine_unsafe", "client_import")
    return str(path)


def engine_command(engine, config_path):
    if engine == "sing-box":
        return [trusted_engine(SING_BOX), "run", "-c", str(config_path)], "sing-box"
    if engine == "xray":
        return [trusted_engine(XRAY), "run", "-config", str(config_path)], "xray"
    fail("probe_engine_invalid", "client_import")


def client_route_config(server, protocol, ports, config):
    if protocol != "vless+reality":
        fail("probe_engine_invalid", "client_import")
    try:
        ip = str(IPv4Address(server))
        ssh_port = config["ssh_port"]
        route = config["route_ipv4"]
        profile = config["profile"]
        if (type(ssh_port) is not int or not 1 <= ssh_port <= 65535
                or not isinstance(route, str) or not isinstance(profile, str)
                or len(profile) > HELPER_REQUEST_LIMIT or any(char.isspace() for char in profile)):
            raise ValueError
        route = str(IPv4Address(route))
        link = urlsplit(profile)
        query = parse_qs(link.query, keep_blank_values=True)
        port = link.port
        if (link.scheme == "vless" and link.hostname == ip and link.username
                and link.password is None and port and query.get("security") == ["reality"]
                and query.get("type", ["tcp"]) == ["tcp"] and isinstance(ports, list)
                and any(isinstance(entry, list) and len(entry) == 2 and entry[0] == "tcp"
                        and type(entry[1]) is int and entry[1] == port for entry in ports)):
            return ip, ssh_port, route, profile, port
    except (KeyError, TypeError, ValueError):
        pass
    fail("probe_config_invalid", "client_import")


def trusted_route_helper():
    path = Path(os.environ.get("VPNCTLD_SERVERSCAMP_HELPER", ""))
    if not path.is_absolute() or ".." in path.parts:
        return None
    try:
        if path.is_symlink():
            return None
        resolved = path.resolve(strict=True)
        info = resolved.stat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022
                or not os.access(resolved, os.X_OK)):
            return None
        for parent in set(path.parents) | set(resolved.parents):
            info = parent.stat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
                return None
    except (OSError, RuntimeError, ValueError):
        return None
    return resolved


def unique_helper_fields(pairs):
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise ValueError
    return fields


def read_helper_response(process, payload, deadline):
    output = bytearray()
    pending = memoryview(payload)
    with process.stdin, process.stdout, selectors.DefaultSelector() as ready:
        os.set_blocking(process.stdin.fileno(), False)
        os.set_blocking(process.stdout.fileno(), False)
        ready.register(process.stdin, selectors.EVENT_WRITE)
        ready.register(process.stdout, selectors.EVENT_READ)
        while ready.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            for key, event in ready.select(remaining):
                if event == selectors.EVENT_WRITE:
                    pending = pending[os.write(key.fd, pending):]
                    if not pending:
                        ready.unregister(key.fileobj)
                        key.fileobj.close()
                else:
                    chunk = os.read(key.fd, HELPER_OUTPUT_LIMIT + 1 - len(output))
                    if not chunk:
                        ready.unregister(key.fileobj)
                    output.extend(chunk)
                    if len(output) > HELPER_OUTPUT_LIMIT:
                        return None
    if process.wait(timeout=max(0, deadline - time.monotonic())) != 0:
        return None
    response = json.loads(output.decode("utf-8"), object_pairs_hook=unique_helper_fields)
    return response if isinstance(response, dict) else None


def route_helper_request(helper, request, deadline):
    if time.monotonic() >= deadline:
        return None
    process = None
    try:
        payload = json.dumps(request, separators=(",", ":")).encode()
        if len(payload) > HELPER_REQUEST_LIMIT:
            return None
        # The daemon kills the inherited runner group even on normal exit.
        # Keeping the helper in that group also covers its SSH children.
        process = subprocess.Popen(
            [helper], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
        )
        return read_helper_response(process, payload, deadline)
    except (OSError, ValueError, RecursionError, subprocess.TimeoutExpired):
        return None
    finally:
        if process is not None and process.poll() is None:
            process.kill()
            try:
                process.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                pass


def run_client_route(server, protocol, ports, config):
    ip, ssh_port, route, profile, port = client_route_config(server, protocol, ports, config)
    deadline = time.monotonic() + CLIENT_ROUTE_TIMEOUT
    helper = trusted_route_helper()
    outage = {"action": "outage", "ip": ip, "ssh_port": ssh_port, "vpn_ports": [port]}
    control = route_helper_request(helper, outage, deadline) if helper is not None else None
    if (control is None or control.get("control_ok") is not True
            or control.get("route_ipv4") != route or type(control.get("all_timed_out")) is not bool):
        emit("external_path", "unknown", "client_route_unknown", client="client-route")
        return
    if control["all_timed_out"]:
        emit("external_path", "blocked", "client_route_timeout", client="client-route")
        return

    started = time.monotonic()
    if started >= deadline:
        emit("external_path", "unknown", "client_route_deadline", client="client-route")
        return
    verify = {"action": "verify", "ip": ip, "profiles": [profile], "published": False}
    transfer = route_helper_request(helper, verify, deadline)
    if transfer is not None and transfer.get("ok") is True:
        emit("transfer", "verified", latency=int((time.monotonic() - started) * 1000),
             client="client-route")
    else:
        emit("transfer", "blocked", "transfer_failed", client="client-route")


def main():
    server, protocol, ports = load_request()
    if not CHECK_URL.startswith("https://"):
        fail("check_url_invalid", "transfer")
    trusted_config_dir()
    name = hashlib.sha256(server.encode()).hexdigest() + "." + protocol + ".json"
    template_path = CONFIG_DIR / name
    trusted_file(template_path)
    try:
        wrapper = json.loads(template_path.read_bytes())
        engine = wrapper["engine"]
        config = wrapper["config"]
    except (OSError, KeyError, TypeError, ValueError, RecursionError):
        fail("probe_config_invalid", "client_import")

    if engine == "client-route":
        run_client_route(server, protocol, ports, config)
        return

    port = free_port()
    config = replace_port(config, port)
    with tempfile.TemporaryDirectory(prefix="vpnctl-assurance-") as tmp:
        os.chmod(tmp, 0o700)
        config_path = Path(tmp) / "config.json"
        config_path.write_text(json.dumps(config, separators=(",", ":")))
        os.chmod(config_path, 0o600)
        command, client_kind = engine_command(engine, config_path)
        try:
            process = subprocess.Popen(
                command,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                close_fds=True,
                env=SAFE_ENV,
            )
        except OSError:
            fail("client_start_failed", "client_import")
        try:
            deadline = time.monotonic() + START_TIMEOUT
            while time.monotonic() < deadline:
                if process.poll() is not None:
                    fail("client_start_failed", "client_import")
                with socket.socket() as sock:
                    sock.settimeout(0.1)
                    if sock.connect_ex(("127.0.0.1", port)) == 0:
                        break
                time.sleep(0.05)
            else:
                fail("client_start_timeout", "client_import")

            started = time.monotonic()
            result = subprocess.run(
                [
                    "/usr/bin/curl",
                    "-q",
                    "--proto",
                    "=https",
                    "--silent",
                    "--show-error",
                    "--output",
                    "/dev/null",
                    "--write-out",
                    "%{http_code}",
                    "--connect-timeout",
                    "8",
                    "--max-time",
                    str(int(TRANSFER_TIMEOUT)),
                    "--socks5-hostname",
                    f"127.0.0.1:{port}",
                    CHECK_URL,
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
                text=True,
                timeout=TRANSFER_TIMEOUT + 2,
                check=False,
                env=SAFE_ENV,
            )
            latency = int((time.monotonic() - started) * 1000)
            if result.returncode != 0:
                fail("handshake_timeout", "handshake")
            if result.stdout.strip() != "204":
                fail("transfer_failed", "transfer")
            emit("transfer", "verified", latency=latency, client=client_kind)
        except subprocess.TimeoutExpired:
            fail("handshake_timeout", "handshake")
        except OSError:
            fail("transfer_tool_failed", "transfer")
        finally:
            stop_process(process)


if __name__ == "__main__":
    main()
