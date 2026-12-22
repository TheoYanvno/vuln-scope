"""What software is on an asset: services (from a scan, Nmap's XML, or typed in) and packages (from the
project's own lock files).

Package files read: requirements.txt-style lists with pinned versions (name==1.2.3), `pip freeze` and
`pip list --format=json` output, package-lock.json (v1, v2 and v3) and poetry.lock. Unpinned requirements
(name>=1.0) are listed as unpinned: their real version can't be known from the file.
"""
from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass
from pathlib import Path

# A service's product name, as banners and Nmap write it, to NVD's vendor:product names.
CPE_NAMES = {
    "openssh": ("openbsd", "openssh"), "nginx": ("f5", "nginx"), "apache": ("apache", "http_server"), "apache httpd": ("apache", "http_server"),
    "httpd": ("apache", "http_server"), "microsoft-iis": ("microsoft", "internet_information_services"), "iis": ("microsoft", "internet_information_services"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"), "vsftpd": ("beasts", "vsftpd"), "proftpd": ("proftpd", "proftpd"),
    "postfix": ("postfix", "postfix"), "exim": ("exim", "exim"), "mysql": ("oracle", "mysql"), "mariadb": ("mariadb", "mariadb"),
    "postgresql": ("postgresql", "postgresql"), "redis": ("redis", "redis"), "lighttpd": ("lighttpd", "lighttpd"), "caddy": ("caddyserver", "caddy"),
    "openssl": ("openssl", "openssl"), "dropbear": ("dropbear_ssh_project", "dropbear_ssh"), "tomcat": ("apache", "tomcat"), "apache tomcat": ("apache", "tomcat"),
    "samba": ("samba", "samba"), "dovecot": ("dovecot", "dovecot"), "bind": ("isc", "bind"), "squid": ("squid-cache", "squid"), "haproxy": ("haproxy", "haproxy"),
}

# Vendors NVD has renamed, so an older Nmap CPE still matches.
VENDOR_ALIASES = {"igor_sysoev": "f5", "nginx": "f5", "vsftpd": "beasts", "openssh": "openbsd", "mysql": "oracle", "sun": "oracle"}


def vendor(name: str) -> str:
    return VENDOR_ALIASES.get(name.lower(), name.lower())


BANNERS = [
    (re.compile(r"^SSH-[\d.]+-OpenSSH_([\w.]+)", re.I), "openssh"), (re.compile(r"^SSH-[\d.]+-dropbear_([\w.]+)", re.I), "dropbear"),
    (re.compile(r"Server:\s*nginx/([\w.]+)", re.I), "nginx"), (re.compile(r"Server:\s*Apache/([\w.]+)", re.I), "apache"),
    (re.compile(r"Server:\s*Microsoft-IIS/([\w.]+)", re.I), "microsoft-iis"), (re.compile(r"Server:\s*lighttpd/([\w.]+)", re.I), "lighttpd"),
    (re.compile(r"Server:\s*Apache-Coyote|Server:\s*Apache Tomcat/([\w.]+)", re.I), "tomcat"),
    (re.compile(r"\(vsFTPd ([\w.]+)\)", re.I), "vsftpd"), (re.compile(r"ProFTPD ([\w.]+)", re.I), "proftpd"),
    (re.compile(r"ESMTP Postfix", re.I), "postfix"), (re.compile(r"ESMTP Exim ([\w.]+)", re.I), "exim"),
    (re.compile(r"(\d+\.\d+\.\d+)-MariaDB", re.I), "mariadb"), (re.compile(r"redis_version:([\w.]+)"), "redis"),
]


@dataclass
class Service:
    host: str
    port: int
    proto: str = "tcp"
    product: str = ""
    version: str = ""
    cpe: str = ""
    banner: str = ""
    how: str = "manual"


@dataclass
class Package:
    ecosystem: str  # PyPI or npm
    name: str
    version: str
    file: str


def from_banner(banner: str) -> tuple[str, str]:
    """(product, version) read from a service's greeting or HTTP Server header."""
    for rx, product in BANNERS:
        m = rx.search(banner)
        if m:
            version = next((g for g in m.groups() if g), "") if m.groups() else ""
            return product, re.sub(r"[.\s]+$", "", version)
    return "", ""


def cpe_for(product: str, version: str, cpe: str = "") -> tuple[str, str, str]:
    """(vendor, product, version) in NVD's naming, from an Nmap CPE or a product name."""
    if cpe:
        parts = cpe.replace("cpe:/", "cpe:2.3:").split(":")
        if len(parts) >= 5:
            v = parts[5] if len(parts) > 5 and parts[5] not in ("", "*", "-") else version
            return parts[3], parts[4], v
    name = product.lower().strip()
    vendor, prod = CPE_NAMES.get(name, CPE_NAMES.get(name.split()[0] if name else "", ("", "")))
    return vendor, prod, version


def nmap_xml(text: str) -> list[Service]:
    """Open ports from `nmap -sV -oX file.xml`."""
    root = ET.fromstring(text)
    out = []
    for h in root.iter("host"):
        addr = next((a.get("addr") for a in h.iter("address") if a.get("addrtype") in ("ipv4", "ipv6")), None)
        if not addr:
            continue
        for p in h.iter("port"):
            st = p.find("state")
            if st is None or st.get("state") != "open":
                continue
            svc = p.find("service")
            product = (svc.get("product") if svc is not None else "") or (svc.get("name") if svc is not None else "") or ""
            cpe = next((c.text for c in (svc.iter("cpe") if svc is not None else []) if c.text and c.text.startswith("cpe:/a:")), "")
            out.append(Service(addr, int(p.get("portid")), p.get("protocol", "tcp"), product, (svc.get("version") if svc is not None else "") or "", cpe or "",
                               " ".join(filter(None, [svc.get("product"), svc.get("version"), svc.get("extrainfo")])) if svc is not None else "", "nmap"))
    return out


_REQ = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?\s*(===|==|>=|~=|<=|>|<|!=)?\s*([^\s;#,]+)?")


def normalize_pypi(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def read_packages(path: str | Path) -> tuple[list[Package], list[str]]:
    """(pinned packages, names that aren't pinned) from one file."""
    p = Path(path)
    text = p.read_text(encoding="utf-8-sig", errors="replace")
    pinned, loose = [], []
    if p.name == "package-lock.json" or (p.suffix == ".json" and '"lockfileVersion"' in text[:500]):
        data = json.loads(text)
        if "packages" in data:
            for k, v in data["packages"].items():
                if k and v.get("version") and not v.get("link"):
                    pinned.append(Package("npm", k.split("node_modules/")[-1], v["version"], p.name))
        else:
            def walk(deps):
                for name, v in (deps or {}).items():
                    if v.get("version"):
                        pinned.append(Package("npm", name, v["version"], p.name))
                    walk(v.get("dependencies"))
            walk(data.get("dependencies"))
    elif p.suffix == ".json":
        for r in json.loads(text):  # pip list --format=json
            pinned.append(Package("PyPI", normalize_pypi(r["name"]), r["version"], p.name))
    elif p.name == "poetry.lock":
        for m in re.finditer(r'\[\[package\]\]\s*\nname = "([^"]+)"\s*\nversion = "([^"]+)"', text):
            pinned.append(Package("PyPI", normalize_pypi(m[1]), m[2], p.name))
    else:
        for line in text.splitlines():
            line = line.split("#")[0].strip()
            if not line or line.startswith(("-", "git+", "http")):
                continue
            m = _REQ.match(line)
            if not m:
                continue
            if m[3] in ("==", "===") and m[4] and "*" not in m[4]:
                pinned.append(Package("PyPI", normalize_pypi(m[1]), m[4], p.name))
            else:
                loose.append(normalize_pypi(m[1]))
    seen, unique = set(), []
    for pk in pinned:
        if (pk.ecosystem, pk.name, pk.version) not in seen:
            seen.add((pk.ecosystem, pk.name, pk.version))
            unique.append(pk)
    return unique, loose
