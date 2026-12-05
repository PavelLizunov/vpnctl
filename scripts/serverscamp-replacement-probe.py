#!/usr/bin/env python3
"""Verify a ServersCamp replacement using a trusted, operator-configured route.

Configuration JSON: xray, egress_url, client_ipv4, and for WebSocket
cloudflare_zone, cloudflare_token_file, lego, lego_email, lego_state.
The daemon sends only a short-lived probe profile through stdin.
"""

import ipaddress
from concurrent.futures import ThreadPoolExecutor
import json
import os
from pathlib import Path
import re
import socket
import ssl
import subprocess
import sys
import tempfile
import time
from urllib.parse import parse_qs, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def require(condition, message):
    if not condition:
        raise ValueError(message)


def ipv4(value):
    return str(ipaddress.IPv4Address(value))


def hostname(value):
    require(
        isinstance(value, str) and len(value) <= 253 and "." in value
        and all(re.fullmatch(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?", label)
                for label in value.split(".")),
        "Invalid WebSocket hostname",
    )
    return value.lower()


def executable(value):
    path = Path(value)
    info = path.stat()
    require(
        path.is_absolute() and path.is_file() and info.st_uid == 0
        and not info.st_mode & 0o022 and os.access(path, os.X_OK),
        "The configured executable is not trusted",
    )
    return str(path)


class Probe:
    def __init__(self, config):
        self.config = config
        self.client_ipv4 = ipv4(config["client_ipv4"])
        self.egress_url = config["egress_url"]
        destination = urlsplit(self.egress_url)
        require(destination.scheme == "https" and destination.hostname
                and not destination.username and not destination.password,
                "The egress check requires an HTTPS URL")
        self.opener = build_opener(ProxyHandler({}), NoRedirect())

    def egress(self, proxy=None):
        args = [
            "curl", "--fail", "--silent", "--show-error", "--max-time", "10",
            "--max-filesize", "256", "--proto", "=https", "--noproxy", "",
            "--proxy", proxy or "", "--", self.egress_url,
        ]
        completed = subprocess.run(args, capture_output=True, timeout=12, check=True)
        return ipv4(completed.stdout.decode("ascii").strip())

    def control(self):
        require(self.egress() == self.client_ipv4, "The configured client route is unavailable")

    def cloudflare_token(self):
        token_file = Path(self.config["cloudflare_token_file"])
        require(token_file.is_absolute(), "Cloudflare token path must be absolute")
        value = token_file.read_text(encoding="ascii").strip()
        require(bool(re.fullmatch(r"[a-zA-Z0-9_-]{16,180}", value)), "Invalid Cloudflare token")
        return value

    def cloudflare(self, method, path, body=None):
        zone = self.config["cloudflare_zone"]
        require(bool(re.fullmatch(r"[a-fA-F0-9]{32}", zone)), "Invalid Cloudflare zone")
        request = Request(
            f"https://api.cloudflare.com/client/v4/zones/{zone}/dns_records{path}",
            data=json.dumps(body).encode() if body is not None else None,
            headers={
                "Authorization": "Bearer " + self.cloudflare_token(),
                "Accept": "application/json",
                "Content-Type": "application/json",
            },
            method=method,
        )
        with self.opener.open(request, timeout=10) as response:
            raw = response.read(131073)
        require(len(raw) <= 131072, "Cloudflare response exceeded its limit")
        response = json.loads(raw)
        require(response.get("success") is True, "Cloudflare could not complete the DNS request")
        return response["result"]

    def record(self, domain, allow_absent=False):
        names = self.cloudflare("GET", "?" + urlencode({"name": domain, "per_page": 100}))
        require(isinstance(names, list) and len(names) < 100, "The DNS hostname is ambiguous")
        found = [row for row in names if row.get("name", "").lower().rstrip(".") == domain]
        matching = [row for row in found if row.get("type") == "A"]
        require(not any(row.get("type") in {"AAAA", "CNAME"} for row in found),
                "The hostname cannot have AAAA or CNAME records")
        if allow_absent and not matching:
            return None
        require(len(matching) == 1, "The hostname needs exactly one A record")
        record = matching[0]
        require(record.get("proxied") is False and re.fullmatch(r"[a-fA-F0-9]{32}", record["id"]),
                "The A record must use DNS-only mode")
        return record

    def preflight(self, request):
        executable(self.config["xray"])
        self.control()
        if request.get("domain") is None:
            return {"ok": True}
        domain = hostname(request["domain"])
        executable(self.config["lego"])
        record = self.record(domain)
        ip = ipv4(record["content"])
        require(ip == ipv4(request["old_ip"]),
                "The WebSocket DNS no longer points to the original VPS")
        return {"ok": True, "record": {
            "id": record["id"], "ip": ip, "ttl": record["ttl"],
            "comment": record.get("comment"), "tags": record.get("tags") or [],
        }}

    def outage(self, request):
        require(self.config.get("outage_probe") is True,
                "This runner is not the designated client outage probe")
        ip = ipv4(request["ip"])
        ports = request["vpn_ports"]
        require(isinstance(ports, list) and ports, "Expected configured TCP VPN ports")
        endpoints = [request["ssh_port"], *ports]
        require(all(type(port) is int and 1 <= port <= 65535 for port in endpoints),
                "Invalid port for outage check")
        self.control()

        def timed_out(port):
            try:
                with socket.create_connection((ip, port), timeout=3):
                    return False
            except TimeoutError:
                return True
            except OSError:
                return False

        with ThreadPoolExecutor(max_workers=4) as pool:
            all_timed_out = all(pool.map(timed_out, set(endpoints)))
        return {"control_ok": True, "route_ipv4": self.client_ipv4, "all_timed_out": all_timed_out}

    def certificate(self, request):
        domain = hostname(request["domain"])
        state = Path(self.config["lego_state"])
        require(state.is_absolute() and not state.is_symlink(), "Invalid private certificate state path")
        state.mkdir(mode=0o700, parents=True, exist_ok=True)
        require(state.stat().st_uid == os.geteuid() and not state.stat().st_mode & 0o077,
                "Certificate state belongs in a private directory")
        args = [
            executable(self.config["lego"]), "--path", str(state), "--accept-tos",
            "--email", self.config["lego_email"], "--dns", "cloudflare", "--domains", domain,
        ]
        chain = state / "certificates" / f"{domain}.crt"
        key = state / "certificates" / f"{domain}.key"
        command = ["renew", "--days", "21"] if chain.is_file() and key.is_file() else ["run"]
        subprocess.run(
            args + command, env={**os.environ, "CF_DNS_API_TOKEN": self.cloudflare_token()},
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
            timeout=280, check=True,
        )
        require(chain.stat().st_size < 65536 and key.stat().st_size < 65536,
                "Unexpected certificate size")
        return {"chain": chain.read_text(encoding="ascii"), "key": key.read_text(encoding="ascii")}

    def publish_dns(self, request):
        domain = hostname(request["domain"])
        target = ipv4(request["ip"])
        previous = request["old_ip"]
        record = self.record(domain, allow_absent=previous is None)
        current = ipv4(record["content"]) if record else None
        if previous is not None:
            previous = ipv4(previous)
        require(current in {previous, target}, "DNS points to a different VPS than expected")
        if record is None:
            suspended = request["suspended_record"]
            fields = {"name": domain, "type": "A", "content": target, "proxied": False,
                      "ttl": suspended["ttl"], "tags": suspended["tags"]}
            if suspended["comment"] is not None:
                fields["comment"] = suspended["comment"]
            self.cloudflare("POST", "", fields)
        elif current != target:
            result = self.cloudflare("PATCH", "/" + record["id"], {"content": target})
            require(result.get("content") == target and result.get("name", "").lower() == domain,
                    "DNS update was not confirmed")
        require(self.record(domain)["content"] == target, "DNS readback failed")
        self.wait_dns(domain, {target})

    def suspend_dns(self, request):
        domain = hostname(request["domain"])
        original = request["record"]
        self.withdraw_record(domain, ipv4(original["ip"]), original["id"])

    def withdraw_candidate_dns(self, request):
        self.withdraw_record(hostname(request["domain"]), ipv4(request["ip"]))

    def withdraw_record(self, domain, ip, record_id=None):
        record = self.record(domain, allow_absent=True)
        if record is not None:
            require((record_id is None or record["id"] == record_id) and ipv4(record["content"]) == ip,
                    "The DNS record changed since preflight")
            self.cloudflare("DELETE", "/" + record["id"])
            require(self.record(domain, allow_absent=True) is None, "DNS suspension was not confirmed")
        self.wait_dns(domain, set())
        require(self.record(domain, allow_absent=True) is None, "The DNS record reappeared")

    @staticmethod
    def wait_dns(domain, expected):
        deadline = time.monotonic() + 195
        while time.monotonic() < deadline:
            try:
                addresses = {row[4][0] for row in socket.getaddrinfo(domain, None)}
                if addresses == expected:
                    return
            except socket.gaierror as error:
                if not expected and error.errno in (socket.EAI_NONAME, getattr(socket, "EAI_NODATA", socket.EAI_NONAME)):
                    return
            time.sleep(3)
        raise TimeoutError("DNS has not propagated on the configured route")

    def dns_address(self, request):
        domain = hostname(request["domain"])
        record = self.record(domain, allow_absent=True)
        return {"ip": ipv4(record["content"]) if record else None}

    def verify_tls(self, request):
        ip, domain = ipv4(request["ip"]), hostname(request["domain"])
        port = int(request["port"])
        require(1 <= port <= 65535, "Invalid WebSocket port")
        self.control()
        context = ssl.create_default_context()
        deadline = time.monotonic() + 130
        while time.monotonic() < deadline:
            try:
                with socket.create_connection((ip, port), timeout=5) as sock:
                    with context.wrap_socket(sock, server_hostname=domain):
                        return
            except OSError:
                time.sleep(2)
        raise TimeoutError("The candidate did not serve the expected TLS hostname")

    def verify(self, request):
        ip = ipv4(request["ip"])
        profiles = request["profiles"]
        require(isinstance(profiles, list) and 1 <= len(profiles) <= 3,
                "The probe expects one to three VLESS profiles")
        self.control()
        xray = executable(self.config["xray"])
        for profile in profiles:
            with tempfile.TemporaryDirectory(prefix="serverscamp-probe-") as work:
                port = free_port()
                config = Path(work) / "client.json"
                config.write_text(json.dumps(xray_profile(profile, ip, port, request["published"])), encoding="utf-8")
                with subprocess.Popen(
                    [xray, "run", "-c", str(config)], stdin=subprocess.DEVNULL,
                    stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                ) as process:
                    try:
                        wait_for_client(process, port)
                        require(self.egress(f"socks5h://127.0.0.1:{port}") == ip,
                                "VPN probe did not exit through the candidate")
                    finally:
                        process.terminate()
                        try:
                            process.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            process.kill()
                            process.wait()


def free_port():
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


def wait_for_client(process, port):
    deadline = time.monotonic() + 6
    while time.monotonic() < deadline and process.poll() is None:
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.1):
                return
        except OSError:
            time.sleep(0.1)
    raise TimeoutError("The isolated VPN probe could not start")


def xray_profile(profile, ip, port, published=False):
    link = urlsplit(profile)
    query = parse_qs(link.query)

    def option(name, default=""):
        return query.get(name, [default])[0]

    protocol = option("type", "tcp")
    security = option("security")
    identity = unquote(link.username or "")
    require(link.scheme == "vless" and link.port and re.fullmatch(r"[a-fA-F0-9-]{36}", identity),
            "Invalid VLESS probe profile")
    settings = {"network": protocol, "security": security}
    if protocol in {"tcp", "xhttp"} and security == "reality":
        settings["realitySettings"] = {
            "serverName": hostname(option("sni")), "fingerprint": option("fp", "chrome"),
            "password": option("pbk"), "shortId": option("sid"), "spiderX": option("spx", "/"),
        }
        if protocol == "xhttp":
            settings["xhttpSettings"] = {"path": option("path", "/"), "mode": option("mode", "auto")}
    elif protocol == "ws" and security == "tls":
        settings["tlsSettings"] = {
            "serverName": hostname(option("sni", link.hostname)), "fingerprint": option("fp", "chrome"),
        }
        settings["wsSettings"] = {"path": option("path", "/"), "host": hostname(option("host", link.hostname))}
    else:
        raise ValueError("Unsupported VPN probe profile")
    user = {"id": identity, "encryption": "none"}
    if option("flow"):
        user["flow"] = option("flow")
    return {
        "log": {"loglevel": "none"},
        "inbounds": [{"listen": "127.0.0.1", "port": port, "protocol": "socks",
                      "settings": {"auth": "noauth", "udp": False}}],
        "outbounds": [{"protocol": "vless", "streamSettings": settings,
                       "settings": {"vnext": [{"address": link.hostname if published else ip,
                                               "port": link.port, "users": [user]}]}}],
    }


def main():
    os.umask(0o077)
    config_path = Path(os.environ.get(
        "VPNCTLD_SERVERSCAMP_PROBE_CONFIG", "/etc/vpnctl/serverscamp-probe.json",
    ))
    config = json.loads(config_path.read_bytes())
    payload = sys.stdin.buffer.read(65537)
    require(len(payload) <= 65536, "Request exceeded its limit")
    request = json.loads(payload)
    probe = Probe(config)
    operations = {
        "preflight": probe.preflight, "outage": probe.outage, "certificate": probe.certificate,
        "verify": probe.verify, "dns": probe.publish_dns, "dns_address": probe.dns_address,
        "suspend_dns": probe.suspend_dns,
        "withdraw_candidate_dns": probe.withdraw_candidate_dns,
        "tls": probe.verify_tls,
    }
    result = operations[request["action"]](request)
    print(json.dumps(result if result is not None else {"ok": True}))


if __name__ == "__main__":
    try:
        main()
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError):
        print("ServersCamp probe could not complete its configured operation.", file=sys.stderr)
        sys.exit(1)
