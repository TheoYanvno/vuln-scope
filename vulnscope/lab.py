"""A safe practice lab: an asset list, an Nmap result, a Python requirements file and an npm lock file, with
practice vulnerability records to match them against. The records use the made-up year 2099 and say so: they
are not real vulnerabilities, so the lab can be shared and tested without implying anything about real software."""
from __future__ import annotations

import json
from pathlib import Path

NOTE = "Practice record (not a real vulnerability): "


def _nvd(cid, product_cpe, summary, vector, score, **rng):
    match = {"vulnerable": True, "criteria": product_cpe, **rng}
    return {"cve": {"id": cid, "published": "2099-01-15T00:00:00.000", "descriptions": [{"lang": "en", "value": NOTE + summary}],
                    "metrics": {"cvssMetricV31": [{"type": "Primary", "cvssData": {"baseScore": score, "vectorString": vector}}]},
                    "configurations": [{"nodes": [{"cpeMatch": [match]}]}]}}


def files() -> dict[str, str]:
    nvd = {"vulnerabilities": [
        _nvd("CVE-2099-10001", "cpe:2.3:a:openbsd:openssh:*:*:*:*:*:*:*:*", "a sign-in bypass in older OpenSSH releases.", "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H", 8.1,
             versionEndExcluding="9.3p2"),
        _nvd("CVE-2099-10002", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "a request smuggling flaw in nginx.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N", 9.1,
             versionStartIncluding="1.16.0", versionEndExcluding="1.20.1"),
        _nvd("CVE-2099-10003", "cpe:2.3:a:samba:samba:*:*:*:*:*:*:*:*", "a file share permission flaw in Samba.", "CVSS:3.1/AV:A/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N", 5.7,
             versionEndIncluding="4.13.5"),
        _nvd("CVE-2099-10004", "cpe:2.3:a:beasts:vsftpd:3.0.3:*:*:*:*:*:*:*", "a crash in vsftpd 3.0.3.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:L", 5.3),
        _nvd("CVE-2099-10005", "cpe:2.3:a:f5:nginx:*:*:*:*:*:*:*:*", "a flaw in very old nginx only.", "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N", 5.3,
             versionEndExcluding="1.10.0"),
    ]}
    kev = {"vulnerabilities": [{"cveID": "CVE-2099-10002", "dateAdded": "2099-02-01", "knownRansomwareCampaignUse": "Known", "dueDate": "2099-02-22",
                                "vulnerabilityName": NOTE + "nginx request smuggling"},
                               {"cveID": "CVE-2099-10010", "dateAdded": "2099-03-01", "knownRansomwareCampaignUse": "Unknown", "dueDate": "2099-03-22",
                                "vulnerabilityName": NOTE + "Flask session flaw"}]}
    osv = {
        "LAB-PY-2099-1.json": {"id": "LAB-PY-2099-1", "aliases": ["CVE-2099-10010"], "summary": NOTE + "a session flaw in Flask.", "published": "2099-02-10T00:00:00Z",
                               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:N"}],
                               "affected": [{"package": {"ecosystem": "PyPI", "name": "flask"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.2.5"}]}]}]},
        "LAB-PY-2099-2.json": {"id": "LAB-PY-2099-2", "aliases": [], "summary": NOTE + "a header flaw in requests before 2.0.", "published": "2099-02-11T00:00:00Z",
                               "database_specific": {"severity": "MODERATE"},
                               "affected": [{"package": {"ecosystem": "PyPI", "name": "requests"}, "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.0.0"}]}]}]},
        "LAB-JS-2099-1.json": {"id": "LAB-JS-2099-1", "aliases": ["CVE-2099-10020"], "summary": NOTE + "prototype pollution in lodash.", "published": "2099-02-12T00:00:00Z",
                               "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:H/A:H"}],
                               "affected": [{"package": {"ecosystem": "npm", "name": "lodash"}, "ranges": [{"type": "SEMVER", "events": [{"introduced": "4.0.0"}, {"fixed": "4.17.21"}]}]}]},
    }
    nmap = """<?xml version="1.0"?>
<nmaprun scanner="nmap" args="nmap -sV -oX lab-nmap.xml 10.0.0.0/24">
 <host><address addr="10.0.0.10" addrtype="ipv4"/><ports>
  <port protocol="tcp" portid="22"><state state="open"/><service name="ssh" product="OpenSSH" version="8.2p1"><cpe>cpe:/a:openbsd:openssh:8.2p1</cpe></service></port>
  <port protocol="tcp" portid="80"><state state="open"/><service name="http" product="nginx" version="1.18.0"><cpe>cpe:/a:igor_sysoev:nginx:1.18.0</cpe></service></port>
  <port protocol="tcp" portid="443"><state state="closed"/><service name="https"/></port>
 </ports></host>
 <host><address addr="10.0.0.5" addrtype="ipv4"/><ports>
  <port protocol="tcp" portid="21"><state state="open"/><service name="ftp" product="vsftpd" version="3.0.3"><cpe>cpe:/a:vsftpd:vsftpd:3.0.3</cpe></service></port>
  <port protocol="tcp" portid="445"><state state="open"/><service name="netbios-ssn" product="Samba smbd" version="4.13.2"><cpe>cpe:/a:samba:samba:4.13.2</cpe></service></port>
 </ports></host>
</nmaprun>
"""
    lock = {"name": "office-site", "lockfileVersion": 3, "packages": {"": {"name": "office-site"},
                                                                      "node_modules/lodash": {"version": "4.17.15"}, "node_modules/react": {"version": "19.2.0"}}}
    out = {
        "assets.csv": "host,name,owner,criticality,exposure,notes\n10.0.0.10,Web server,IT,critical,internet,Public website\n10.0.0.5,File server,IT,high,internal,Shared drives\n",
        "scope.txt": "# Networks I own and may scan\n10.0.0.0/24\n127.0.0.1/32\n",
        "lab-nmap.xml": nmap,
        "requirements.txt": "flask==2.0.0\nrequests==2.31.0\njinja2>=3.0  # not pinned\n",
        "package-lock.json": json.dumps(lock, indent=1),
        "lab-nvd.json": json.dumps(nvd, indent=1),
        "lab-kev.json": json.dumps(kev, indent=1),
    }
    out.update({f"osv/{k}": json.dumps(v, indent=1) for k, v in osv.items()})
    return out


def make(folder: str | Path) -> list[Path]:
    d = Path(folder)
    paths = []
    for name, text in files().items():
        p = d / name
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text, encoding="utf-8")
        paths.append(p)
    return paths
