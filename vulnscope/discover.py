"""Finding services on authorized systems only.

Every target must be inside the scope file (addresses and networks you own or have written permission to test).
Anything outside it is refused before a single connection is made. The scan is a plain TCP connect to a short
list of ports, at a gentle rate, followed by reading the service's greeting (or one HEAD request for web ports) to
learn its product and version. Nothing is sent that could change or harm the service.
"""
from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from .inventory import Service, from_banner

COMMON_PORTS = [21, 22, 23, 25, 53, 80, 110, 143, 443, 445, 465, 587, 993, 995, 1433, 3306, 3389, 5432, 5900, 6379, 8000, 8080, 8443, 9200]
WEB_PORTS = {80, 8000, 8080}
TLS_PORTS = {443, 8443}
NAMES = {21: "ftp", 22: "ssh", 23: "telnet", 25: "smtp", 53: "dns", 80: "http", 110: "pop3", 143: "imap", 443: "https", 445: "smb", 465: "smtps", 587: "smtp",
         993: "imaps", 995: "pop3s", 1433: "mssql", 3306: "mysql", 3389: "rdp", 5432: "postgresql", 5900: "vnc", 6379: "redis", 8000: "http", 8080: "http",
         8443: "https", 9200: "elasticsearch"}
MAX_TARGETS = 1024


class OutOfScope(ValueError):
    pass


def load_scope(path: str | Path) -> list:
    nets = []
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        line = line.split("#")[0].strip()
        if line:
            nets.append(ipaddress.ip_network(line, strict=False))
    if not nets:
        raise OutOfScope("the scope file is empty: list the addresses and networks you're authorized to scan")
    return nets


def targets(spec: str, scope: list) -> list[str]:
    """Expand a target (an address, a network, or a host name) and refuse anything outside the scope."""
    try:
        net = ipaddress.ip_network(spec, strict=False)
        hosts = [str(h) for h in (net.hosts() if net.num_addresses > 2 else net)]
    except ValueError:
        hosts = sorted({ai[4][0] for ai in socket.getaddrinfo(spec, None, proto=socket.IPPROTO_TCP)})
    if len(hosts) > MAX_TARGETS:
        raise OutOfScope(f"{spec} has {len(hosts)} addresses; scan at most {MAX_TARGETS} at a time")
    outside = [h for h in hosts if not any(ipaddress.ip_address(h) in n for n in scope if n.version == ipaddress.ip_address(h).version)]
    if outside:
        raise OutOfScope(f"not in your scope file, so not scanned: {', '.join(outside[:5])}{'…' if len(outside) > 5 else ''}")
    return hosts


def probe(host: str, port: int, timeout: float = 1.5) -> Service | None:
    try:
        sock = socket.create_connection((host, port), timeout=timeout)
    except OSError:
        return None
    banner = ""
    try:
        sock.settimeout(timeout)
        if port in TLS_PORTS:
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE  # securecode: ignore SC008 -- reading the Server header of your own hosts, nothing secret is sent
            sock = ctx.wrap_socket(sock, server_hostname=host)
        if port in WEB_PORTS or port in TLS_PORTS:
            sock.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\nUser-Agent: VulnScope\r\n\r\n".encode())
        banner = sock.recv(1024).decode("latin-1", errors="replace")
    except (OSError, ssl.SSLError):
        pass
    finally:
        sock.close()
    product, version = from_banner(banner)
    return Service(host, port, "tcp", product or NAMES.get(port, ""), version, "", banner.strip()[:300], "scan")


def scan(spec: str, scope_file: str | Path, ports: list[int] | None = None, workers: int = 32, delay: float = 0.01, timeout: float = 1.5) -> list[Service]:
    scope = load_scope(scope_file)
    hosts = targets(spec, scope)
    jobs = [(h, p) for h in hosts for p in (ports or COMMON_PORTS)]
    found: list[Service] = []

    def run(job):
        time.sleep(delay)
        return probe(job[0], job[1], timeout)

    with ThreadPoolExecutor(max_workers=workers) as ex:
        for s in ex.map(run, jobs):
            if s:
                found.append(s)
    return found
