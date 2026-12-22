"""VulnScope's work: keeping the inventory, matching it against vulnerability data, ranking what to fix first,
and tracking each finding until it's fixed.

How findings are ranked: the CVSS base score, weighed by where the asset sits and how much it matters, with
vulnerabilities attackers are known to use moved to the top.

    priority = CVSS x exposure (internet 1.0, internal 0.7) x criticality (critical 1.0, high 0.9, medium 0.8, low 0.6)
    known exploited (CISA KEV): +3, at most 10

    Fix now: known exploited, or priority 9 and up · This week: 7 and up · This month: 4 and up · Plan: the rest
"""
from __future__ import annotations

import csv
import io
import json
import re
from pathlib import Path

from . import inventory as inv
from .store import Store, iso
from .versions import cmp, in_range, key, osv_affected, osv_fixed, severity

EXPOSURE = {"internet": 1.0, "internal": 0.7}
CRITICALITY = {"critical": 1.0, "high": 0.9, "medium": 0.8, "low": 0.6}
STATUSES = ("open", "in-progress", "fixed", "accepted")


def tier(priority: float, kev: bool) -> str:
    return "fix now" if kev or priority >= 9 else "this week" if priority >= 7 else "this month" if priority >= 4 else "plan"


class VulnScope:
    def __init__(self, store: Store):
        self.s = store

    # ---------- inventory ----------
    def add_asset(self, host: str, name: str = "", owner: str = "", criticality: str = "medium", exposure: str = "internal", notes: str = "") -> None:
        criticality, exposure = criticality.lower(), exposure.lower()
        if criticality not in CRITICALITY or exposure not in EXPOSURE:
            raise ValueError("criticality is low, medium, high or critical; exposure is internet or internal")
        self.s.run("""INSERT INTO assets (host, name, owner, criticality, exposure, notes, added) VALUES (?, ?, ?, ?, ?, ?, ?)
                      ON CONFLICT(host) DO UPDATE SET name = excluded.name, owner = excluded.owner, criticality = excluded.criticality,
                      exposure = excluded.exposure, notes = excluded.notes""", host, name, owner, criticality, exposure, notes, iso())

    def import_assets(self, path: str | Path) -> int:
        n = 0
        for r in csv.DictReader(io.StringIO(Path(path).read_text(encoding="utf-8-sig"))):
            r = {k.strip().lower(): (v or "").strip() for k, v in r.items() if k}
            if r.get("host"):
                self.add_asset(r["host"], r.get("name", ""), r.get("owner", ""), r.get("criticality") or "medium", r.get("exposure") or "internal", r.get("notes", ""))
                n += 1
        return n

    def _ensure(self, host: str) -> None:
        if not self.s.q("SELECT 1 FROM assets WHERE host = ?", host):
            self.add_asset(host)

    def add_services(self, services: list) -> int:
        for sv in services:
            self._ensure(sv.host)
            self.s.run("""INSERT OR REPLACE INTO services (host, port, proto, product, version, cpe, banner, how, seen) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                       sv.host, sv.port, sv.proto, sv.product, sv.version, sv.cpe, sv.banner, sv.how, iso())
        return len(services)

    def add_packages(self, host: str, path: str | Path) -> tuple[int, list[str]]:
        self._ensure(host)
        pkgs, loose = inv.read_packages(path)
        name = Path(path).name
        self.s.run("DELETE FROM packages WHERE host = ? AND file = ?", host, name)  # the file as it is now replaces what it said before
        self.s.many("INSERT OR REPLACE INTO packages (host, ecosystem, name, version, file, seen) VALUES (?, ?, ?, ?, ?, ?)",
                    [(host, p.ecosystem, p.name, p.version, name, iso()) for p in pkgs])
        return len(pkgs), loose

    def packages(self, host: str | None = None) -> list:
        rows = self.s.q("SELECT * FROM packages" + (" WHERE host = ?" if host else ""), *([host] if host else []))
        return [inv.Package(r["ecosystem"], r["name"], r["version"], r["file"]) for r in rows]

    # ---------- matching ----------
    def match(self) -> dict:
        """Match every service and package against the loaded data. New matches become findings; findings that no
        longer match (the software was upgraded or removed) are marked fixed, with the date."""
        assets = {a["host"]: a for a in self.s.q("SELECT * FROM assets")}
        kev = {r["cve"]: r for r in self.s.q("SELECT * FROM kev")}
        cves = {r["id"]: r for r in self.s.q("SELECT * FROM cves")}
        seen: set[tuple] = set()
        new = 0
        for sv in self.s.q("SELECT * FROM services"):
            vendor, product, version = inv.cpe_for(sv["product"], sv["version"], sv["cpe"])
            if not product or not version:
                continue
            for m in self.s.q("SELECT * FROM cpe_matches WHERE product = ?", product):
                if vendor and inv.vendor(m["vendor"]) != inv.vendor(vendor):
                    continue
                exact = m["version"]
                update = (m["criteria"].split(":") + [""] * 7)[6]
                if exact:
                    full = exact + update if update not in ("*", "-", "") else exact
                    base = re.sub(r"p\d+$", "", version)  # OpenSSH 8.9p1 is version 8.9, update p1 in NVD's naming
                    if cmp(full, version) != 0 and not (full == exact and cmp(exact, base) == 0):
                        continue
                if not exact and not in_range(version, m["start_incl"], m["start_excl"], m["end_incl"], m["end_excl"]):
                    continue
                if not exact and not any((m["start_incl"], m["start_excl"], m["end_incl"], m["end_excl"])):
                    continue  # "every version": too broad to be useful evidence
                c = cves.get(m["cve"])
                rng = " and ".join(filter(None, [f">= {m['start_incl']}" if m["start_incl"] else "", f"> {m['start_excl']}" if m["start_excl"] else "",
                                                 f"<= {m['end_incl']}" if m["end_incl"] else "", f"< {m['end_excl']}" if m["end_excl"] else ""])) or f"= {exact}"
                ev = {"seen": f"{sv['product']} {sv['version']} on port {sv['port']} ({sv['how']})", "matched": m["criteria"], "affected versions": rng,
                      "banner": sv["banner"][:200]}
                new += self._record(assets.get(sv["host"]), f"{sv['port']}/{sv['proto']} {product}", "service", m["cve"], version, c, kev, ev, m["end_excl"], seen)
        for p in self.s.q("SELECT * FROM packages"):
            for row in self.s.q("SELECT * FROM osv_affected WHERE ecosystem = ? AND name = ?", p["ecosystem"], p["name"]):
                if not osv_affected(p["version"], row["affected"]):
                    continue
                c = cves.get(row["vuln"])
                aliases = c["aliases"] if c else []
                cve_id = next((a for a in aliases if a.startswith("CVE-")), "")
                fixes = sorted((f for f in osv_fixed(row["affected"]) if cmp(f, p["version"]) > 0), key=key)
                ev = {"seen": f"{p['name']} {p['version']} in {p['file']}", "advisory": row["vuln"], "also known as": ", ".join(aliases) or "—",
                      "fixed in": ", ".join(fixes[:3]) or "no fixed version yet"}
                new += self._record(assets.get(p["host"]), f"{p['ecosystem']} {p['name']}", "package", row["vuln"], p["version"], c, kev, ev,
                                    fixes[0] if fixes else "", seen, kev_id=cve_id)
        resolved = 0
        for f in self.s.q("SELECT id, host, target, vuln FROM findings WHERE status IN ('open', 'in-progress')"):
            if (f["host"], f["target"], f["vuln"]) not in seen:
                self.s.run("UPDATE findings SET status = 'fixed', resolved = ? WHERE id = ?", iso(), f["id"])
                self.s.run("INSERT INTO history (finding_id, at, status, note) VALUES (?, ?, 'fixed', 'No longer detected: upgraded or removed.')", f["id"], iso())
                resolved += 1
        self.s.set_meta("matched", iso())
        return {"new": new, "resolved": resolved, "open": self.s.q("SELECT COUNT(*) AS n FROM findings WHERE status IN ('open', 'in-progress')")[0]["n"]}

    def _record(self, asset, target, kind, vuln, version, c, kev, evidence, fixed_in, seen, kev_id: str = "") -> int:
        host = asset["host"] if asset else ""
        ident = (host, target, vuln)
        if ident in seen:
            return 0
        seen.add(ident)
        score = c["cvss"] if c else None
        known = kev.get(kev_id or vuln)
        pr = round(min(10.0, (score or 5.0) * EXPOSURE[asset["exposure"] if asset else "internal"] * CRITICALITY[asset["criticality"] if asset else "medium"]
                       + (3 if known else 0)), 1)
        if known:
            evidence["known exploited"] = f"in CISA's catalog since {known['added']}" + (", used by ransomware" if known["ransomware"] == "Known" else "")
        if c and c.get("summary"):
            evidence["summary"] = c["summary"][:400]
        now = iso()
        old = self.s.q("SELECT id, status FROM findings WHERE host = ? AND target = ? AND vuln = ?", host, target, vuln)
        if old:
            reopen = old[0]["status"] == "fixed"
            self.s.run("""UPDATE findings SET version = ?, cvss = ?, severity = ?, kev = ?, priority = ?, tier = ?, fixed_in = ?, evidence = ?, last_seen = ?,
                          status = CASE WHEN status = 'fixed' THEN 'open' ELSE status END, resolved = CASE WHEN status = 'fixed' THEN NULL ELSE resolved END
                          WHERE id = ?""", version, score, severity(score), int(bool(known)), pr, tier(pr, bool(known)), fixed_in or "", json.dumps(evidence), now, old[0]["id"])
            if reopen:
                self.s.run("INSERT INTO history (finding_id, at, status, note) VALUES (?, ?, 'open', 'Detected again.')", old[0]["id"], now)
            return 0
        fid = self.s.run("""INSERT INTO findings (host, target, kind, vuln, version, cvss, severity, kev, priority, tier, fixed_in, evidence, first_found, last_seen)
                            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""", host, target, kind, vuln, version, score, severity(score), int(bool(known)), pr,
                         tier(pr, bool(known)), fixed_in or "", json.dumps(evidence), now, now)
        self.s.run("INSERT INTO history (finding_id, at, status, note) VALUES (?, ?, 'open', 'Found.')", fid, now)
        return 1

    # ---------- remediation ----------
    def set_status(self, fid: int, status: str, note: str = "") -> None:
        if status not in STATUSES:
            raise ValueError(f"status is one of: {', '.join(STATUSES)}")
        if status == "accepted" and not note.strip():
            raise ValueError("accepting a risk needs a note saying why")
        if not self.s.q("SELECT 1 FROM findings WHERE id = ?", fid):
            raise ValueError(f"no finding {fid}")
        self.s.run("UPDATE findings SET status = ?, note = ?, resolved = ? WHERE id = ?", status, note, iso() if status in ("fixed", "accepted") else None, fid)
        self.s.run("INSERT INTO history (finding_id, at, status, note) VALUES (?, ?, ?, ?)", fid, iso(), status, note)

    def findings(self, status: str = "", host: str = "", tier_: str = "") -> list[dict]:
        sql, args = "SELECT * FROM findings WHERE 1 = 1", []
        for col, val in (("status", status), ("host", host), ("tier", tier_)):
            if val:
                sql += f" AND {col} = ?"  # securecode: ignore SC005 -- the column names are fixed above; values are parameters
                args.append(val)
        return self.s.q(sql + " ORDER BY kev DESC, priority DESC, cvss DESC", *args)

    def finding(self, fid: int) -> dict | None:
        rows = self.s.q("SELECT * FROM findings WHERE id = ?", fid)
        if not rows:
            return None
        rows[0]["history"] = self.s.q("SELECT at, status, note FROM history WHERE finding_id = ? ORDER BY id", fid)
        return rows[0]

    def status(self) -> dict:
        open_ = self.s.q("SELECT * FROM findings WHERE status IN ('open', 'in-progress') ORDER BY kev DESC, priority DESC")
        return {
            "assets": self.s.q("""SELECT a.*, (SELECT COUNT(*) FROM services s WHERE s.host = a.host) AS services, (SELECT COUNT(*) FROM packages p WHERE p.host = a.host) AS packages,
                                  (SELECT COUNT(*) FROM findings f WHERE f.host = a.host AND f.status IN ('open', 'in-progress')) AS open FROM assets a ORDER BY open DESC, host"""),
            "tiers": {t: sum(1 for f in open_ if f["tier"] == t) for t in ("fix now", "this week", "this month", "plan")},
            "kev": sum(f["kev"] for f in open_),
            "findings": self.s.q("SELECT * FROM findings ORDER BY status IN ('fixed', 'accepted'), kev DESC, priority DESC LIMIT 500"),
            "services": self.s.q("SELECT * FROM services ORDER BY host, port"),
            "data": {"cves": self.s.q("SELECT COUNT(*) AS n FROM cves")[0]["n"], "kev": self.s.q("SELECT COUNT(*) AS n FROM kev")[0]["n"],
                     "matched": self.s.meta("matched")},
            "fixedThisMonth": self.s.q("SELECT COUNT(*) AS n FROM findings WHERE status = 'fixed' AND resolved >= ?", iso()[:7])[0]["n"],
        }
