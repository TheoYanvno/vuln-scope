"""Everything VulnScope knows, in one SQLite file: assets, the services and packages found on them, the
vulnerability data it has loaded (NVD, OSV and CISA's Known Exploited list), and the findings with their history."""
from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone

SCHEMA = [
    "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL)",
    """CREATE TABLE IF NOT EXISTS assets (host TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', owner TEXT NOT NULL DEFAULT '', criticality TEXT NOT NULL DEFAULT 'medium',
       exposure TEXT NOT NULL DEFAULT 'internal', notes TEXT NOT NULL DEFAULT '', added TEXT NOT NULL)""",
    """CREATE TABLE IF NOT EXISTS services (host TEXT NOT NULL, port INTEGER NOT NULL, proto TEXT NOT NULL DEFAULT 'tcp', product TEXT NOT NULL DEFAULT '',
       version TEXT NOT NULL DEFAULT '', cpe TEXT NOT NULL DEFAULT '', banner TEXT NOT NULL DEFAULT '', how TEXT NOT NULL, seen TEXT NOT NULL, PRIMARY KEY (host, port, proto))""",
    """CREATE TABLE IF NOT EXISTS packages (host TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, version TEXT NOT NULL, file TEXT NOT NULL, seen TEXT NOT NULL,
       PRIMARY KEY (host, ecosystem, name, file))""",
    """CREATE TABLE IF NOT EXISTS cves (id TEXT PRIMARY KEY, source TEXT NOT NULL, summary TEXT NOT NULL, cvss REAL, vector TEXT, published TEXT,
       aliases TEXT NOT NULL DEFAULT '[]', data TEXT NOT NULL DEFAULT '{}')""",
    """CREATE TABLE IF NOT EXISTS cpe_matches (cve TEXT NOT NULL, vendor TEXT NOT NULL, product TEXT NOT NULL, version TEXT NOT NULL, start_incl TEXT NOT NULL,
       start_excl TEXT NOT NULL, end_incl TEXT NOT NULL, end_excl TEXT NOT NULL, criteria TEXT NOT NULL, UNIQUE (cve, criteria, start_incl, start_excl, end_incl, end_excl))""",
    "CREATE INDEX IF NOT EXISTS cpe_by_product ON cpe_matches (product)",
    "CREATE TABLE IF NOT EXISTS osv_affected (vuln TEXT NOT NULL, ecosystem TEXT NOT NULL, name TEXT NOT NULL, affected TEXT NOT NULL)",
    "CREATE INDEX IF NOT EXISTS osv_by_name ON osv_affected (ecosystem, name)",
    "CREATE TABLE IF NOT EXISTS kev (cve TEXT PRIMARY KEY, added TEXT, ransomware TEXT, due TEXT, name TEXT)",
    """CREATE TABLE IF NOT EXISTS findings (id INTEGER PRIMARY KEY, host TEXT NOT NULL, target TEXT NOT NULL, kind TEXT NOT NULL, vuln TEXT NOT NULL,
       version TEXT NOT NULL, cvss REAL, severity TEXT NOT NULL, kev INTEGER NOT NULL, priority REAL NOT NULL, tier TEXT NOT NULL, fixed_in TEXT NOT NULL DEFAULT '',
       evidence TEXT NOT NULL, status TEXT NOT NULL DEFAULT 'open', note TEXT NOT NULL DEFAULT '', first_found TEXT NOT NULL, last_seen TEXT NOT NULL,
       resolved TEXT, UNIQUE (host, target, vuln))""",
    "CREATE TABLE IF NOT EXISTS history (id INTEGER PRIMARY KEY, finding_id INTEGER NOT NULL, at TEXT NOT NULL, status TEXT NOT NULL, note TEXT NOT NULL)",
]


def iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


class Store:
    def __init__(self, path: str):
        self.db = sqlite3.connect(path, check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.lock = threading.Lock()
        with self.lock, self.db:
            for s in SCHEMA:
                self.db.execute(s)

    def q(self, sql: str, *args) -> list[dict]:
        with self.lock:
            rows = [dict(r) for r in self.db.execute(sql, args)]
        for r in rows:
            for k in ("evidence", "aliases", "data", "affected"):
                if isinstance(r.get(k), str) and r[k][:1] in "[{":
                    r[k] = json.loads(r[k])
        return rows

    def run(self, sql: str, *args) -> int:
        with self.lock, self.db:
            return self.db.execute(sql, args).lastrowid

    def many(self, sql: str, rows: list[tuple]) -> None:
        with self.lock, self.db:
            self.db.executemany(sql, rows)

    def meta(self, key: str, default=None):
        r = self.q("SELECT value FROM meta WHERE key = ?", key)
        return json.loads(r[0]["value"]) if r else default

    def set_meta(self, key: str, value) -> None:
        self.run("INSERT OR REPLACE INTO meta (key, value) VALUES (?, ?)", key, json.dumps(value))

    def close(self) -> None:
        self.db.close()
