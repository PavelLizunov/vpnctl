"""Probe the exact route from the entrance and match the observed IPv4 egress."""
import concurrent.futures
import ipaddress
import re
import subprocess

IPV4_URLS = ("https://api4.ipify.org", "https://checkip.amazonaws.com")
IPV6_URL = "https://api6.ipify.org"


def expected_egress(row):
    # Snapshots created by the initial publisher may still be on disk at cutover.
    values = row.get("expected_ips")
    if values is None:
        values = [row["expected_host"]]
    addresses = {ipaddress.ip_address(value) for value in values}
    if not addresses or any(not value.is_global or value.is_multicast for value in addresses):
        raise ValueError("invalid egress proof addresses")
    return addresses


def probe(row, auth):
    expected = expected_egress(row)
    urls = IPV4_URLS if any(address.version == 4 for address in expected) else ()
    if any(address.version == 6 for address in expected):
        urls += (IPV6_URL,)
    if not all(re.fullmatch(r"[A-Za-z0-9_.~-]{1,128}", auth[key]) for key in ("username", "password")):
        raise ValueError("invalid local probe credentials")
    settings = f'proxy-user = "{auth["username"]}:{auth["password"]}"\n'
    for url in urls:
        result = subprocess.run(
            ["/usr/bin/curl", "-q", "--config", "-", "-fsS", "--noproxy", "",
             "--proxy", f"socks5h://127.0.0.1:{row['port']}", "--connect-timeout", "3.5",
             "--max-time", "4.5", "--max-filesize", "512", url],
            input=settings.encode(), capture_output=True, timeout=6,
        )
        if result.returncode == 0:
            try:
                if ipaddress.ip_address(result.stdout.decode().strip()) in expected:
                    return True
            except (UnicodeError, ValueError):
                continue
    return False


def parallel_checks(rows, auth):
    with concurrent.futures.ThreadPoolExecutor(max_workers=min(len(rows) or 1, 16)) as pool:
        work = [pool.submit(probe, row, auth) for row in rows]
        for row, result in zip(rows, work):
            try:
                healthy = result.result()
            except (OSError, subprocess.SubprocessError):
                healthy = False
            yield row, healthy
