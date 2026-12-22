"""Vulnerability data, loaded into the store so matching works offline:

- NVD (the US National Vulnerability Database) CVE records in its JSON 2.0 format: from files you download, or
  looked up online for one product and version at a time (`--online`; set NVD_API_KEY for a higher rate limit).
- OSV (osv.dev) records for packages: from files (one record per .json, as in OSV's downloadable archives) or
  looked up online in one batch for all of an asset's packages.
- CISA's Known Exploited Vulnerabilities catalog (known_exploited_vulnerabilities.json): CVEs attackers are using now.
"""
from __future__ import annotations

import json
import os
import time
import urllib.parse
import urllib.request
from pathlib import Path

from .store import Store
from .versions import cvss3

NVD_API = "https://services.nvd.nist.gov/rest/json/cves/2.0"
OSV_API = "https://api.osv.dev/v1"
TIMEOUT = 30


def _get(url: str, data: dict | None = None, headers: dict | None = None) -> dict:
    req = urllib.request.Request(url, data=json.dumps(data).encode() if data is not None else None,
                                 headers={"User-Agent": "VulnScope", "Content-Type": "application/json", **(headers or {})})
    with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # https only: both addresses are fixed above
        return json.loads(r.read())


# ---------- NVD ----------
def _nvd_cve(cve: dict) -> tuple[tuple, list[tuple]]:
    cid = cve["id"]
    summary = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, vector = None, None
    metrics = cve.get("metrics", {})
    for k in ("cvssMetricV31", "cvssMetricV30"):
        if metrics.get(k):
            m = next((x for x in metrics[k] if x.get("type") == "Primary"), metrics[k][0])
            score, vector = m["cvssData"].get("baseScore"), m["cvssData"].get("vectorString")
            break
    if score is None and metrics.get("cvssMetricV2"):
        score = metrics["cvssMetricV2"][0]["cvssData"].get("baseScore")
    matches = []
    for conf in cve.get("configurations", []):
        for node in conf.get("nodes", []):
            for cm in node.get("cpeMatch", []):
                if not cm.get("vulnerable"):
                    continue
                parts = cm["criteria"].split(":")
                if len(parts) < 6 or parts[2] != "a":
                    continue
                matches.append((cid, parts[3], parts[4], parts[5] if parts[5] not in ("*", "-") else "", cm.get("versionStartIncluding", ""),
                                cm.get("versionStartExcluding", ""), cm.get("versionEndIncluding", ""), cm.get("versionEndExcluding", ""), cm["criteria"]))
    return (cid, "nvd", summary[:2000], score, vector, cve.get("published", ""), "[]", "{}"), matches


def load_nvd(store: Store, path: str | Path) -> int:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    return save_nvd(store, data.get("vulnerabilities", []))


def save_nvd(store: Store, vulns: list[dict]) -> int:
    rows, matches = [], []
    for v in vulns:
        row, m = _nvd_cve(v["cve"])
        rows.append(row)
        matches += m
    store.many("INSERT OR REPLACE INTO cves (id, source, summary, cvss, vector, published, aliases, data) VALUES (?, ?, ?, ?, ?, ?, ?, ?)", rows)
    store.many("""INSERT OR IGNORE INTO cpe_matches (cve, vendor, product, version, start_incl, start_excl, end_incl, end_excl, criteria)
                  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""", matches)
    return len(rows)


def nvd_online(store: Store, vendor: str, product: str, version: str) -> int:
    """CVEs NVD lists for one product version (cached in the store). Waits between calls to respect NVD's limits."""
    key = os.environ.get("NVD_API_KEY", "")
    match = f"cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*"
    cache = store.meta("nvd-online", {})
    if match in cache and time.time() - cache[match] < 86400:
        return 0
    total, start = 0, 0
    while True:
        time.sleep(0.7 if key else 6.5)
        data = _get(f"{NVD_API}?{urllib.parse.urlencode({'virtualMatchString': match, 'startIndex': start})}", headers={"apiKey": key} if key else None)
        total += save_nvd(store, data.get("vulnerabilities", []))
        start += data.get("resultsPerPage", 0)
        if not data.get("resultsPerPage") or start >= data.get("totalResults", 0):
            break
    cache[match] = time.time()
    store.set_meta("nvd-online", cache)
    return total


# ---------- KEV ----------
def load_kev(store: Store, path: str | Path) -> int:
    data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
    rows = [(v["cveID"], v.get("dateAdded", ""), v.get("knownRansomwareCampaignUse", ""), v.get("dueDate", ""), v.get("vulnerabilityName", ""))
            for v in data.get("vulnerabilities", [])]
    store.many("INSERT OR REPLACE INTO kev (cve, added, ransomware, due, name) VALUES (?, ?, ?, ?, ?)", rows)
    return len(rows)


# ---------- OSV ----------
def _osv_score(v: dict) -> tuple[float | None, str | None]:
    for s in v.get("severity", []):
        if s.get("type") in ("CVSS_V3", "CVSS_V31", "CVSS_V30"):
            return cvss3(s["score"]), s["score"]
    sev = (v.get("database_specific") or {}).get("severity", "")
    return {"CRITICAL": 9.5, "HIGH": 7.5, "MODERATE": 5.5, "MEDIUM": 5.5, "LOW": 2.5}.get(sev.upper()), None


def save_osv(store: Store, v: dict) -> None:
    score, vector = _osv_score(v)
    store.run("INSERT OR REPLACE INTO cves (id, source, summary, cvss, vector, published, aliases, data) VALUES (?, 'osv', ?, ?, ?, ?, ?, ?)",
              v["id"], (v.get("summary") or v.get("details") or "")[:2000], score, vector, v.get("published", ""), json.dumps(v.get("aliases", [])),
              json.dumps({"references": [r.get("url") for r in v.get("references", [])][:10]}))
    store.run("DELETE FROM osv_affected WHERE vuln = ?", v["id"])
    store.many("INSERT INTO osv_affected (vuln, ecosystem, name, affected) VALUES (?, ?, ?, ?)",
               [(v["id"], a["package"]["ecosystem"], a["package"]["name"].lower() if a["package"]["ecosystem"] == "PyPI" else a["package"]["name"], json.dumps(a))
                for a in v.get("affected", []) if a.get("package")])


def load_osv(store: Store, folder: str | Path) -> int:
    n = 0
    for f in sorted(Path(folder).glob("*.json")):
        try:
            v = json.loads(f.read_text(encoding="utf-8"))
        except ValueError:
            continue
        if "id" in v:
            save_osv(store, v)
            n += 1
    return n


def osv_online(store: Store, packages: list) -> int:
    """Ask osv.dev about every package in one batch, then fetch each new record."""
    queries = [{"package": {"name": p.name, "ecosystem": p.ecosystem}, "version": p.version} for p in packages]
    ids: set[str] = set()
    for i in range(0, len(queries), 500):
        res = _get(f"{OSV_API}/querybatch", {"queries": queries[i:i + 500]})
        for r in res.get("results", []):
            ids |= {v["id"] for v in r.get("vulns", [])}
    known = {r["id"] for r in store.q("SELECT id FROM cves WHERE source = 'osv'")}
    for vid in sorted(ids - known):
        save_osv(store, _get(f"{OSV_API}/vulns/{urllib.parse.quote(vid)}"))
    return len(ids)
