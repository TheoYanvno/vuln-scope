"""A remediation report: what to fix first, on which asset, with the evidence and what to upgrade to. Markdown for
email or a ticket, or a standalone HTML page to print."""
from __future__ import annotations

import html
from datetime import datetime, timezone

from .scope import VulnScope

TIERS = ("fix now", "this week", "this month", "plan")


def markdown(v: VulnScope) -> str:
    st = v.status()
    now = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    L = [f"# Vulnerability report ({now})", "", f"Assets: {len(st['assets'])} · open findings: {sum(st['tiers'].values())} "
         f"({st['kev']} known to be exploited) · fixed this month: {st['fixedThisMonth']}", "", "| When | Open |", "|---|---|"]
    L += [f"| {t} | {st['tiers'][t]} |" for t in TIERS] + [""]
    for t in TIERS:
        rows = v.findings(tier_=t, status="open") + v.findings(tier_=t, status="in-progress")
        if not rows:
            continue
        L += [f"## {t.capitalize()}", "", "| Priority | Asset | Software | Vulnerability | CVSS | Fix | Status |", "|---|---|---|---|---|---|---|"]
        for f in sorted(rows, key=lambda r: (-r["kev"], -r["priority"])):
            fix = f"upgrade to {f['fixed_in']}" if f["fixed_in"] else "see the advisory"
            L.append(f"| {f['priority']}{' ⚠ exploited' if f['kev'] else ''} | {f['host']} | {f['target']} {f['version']} | {f['vuln']} | {f['cvss'] or '?'} | {fix} | {f['status']} |")
        L.append("")
    accepted = v.findings(status="accepted")
    if accepted:
        L += ["## Accepted risks", ""] + [f"- {f['host']} {f['target']} {f['vuln']}: {f['note']}" for f in accepted] + [""]
    L += ["Evidence for each finding: python -m vulnscope show ID", ""]
    return "\n".join(L)


def html_page(v: VulnScope) -> str:
    md = markdown(v)
    body = []
    rows: list[str] = []
    for line in md.splitlines():
        if line.startswith("|"):
            cells = [html.escape(c.strip()) for c in line.strip("|").split("|")]
            if set("".join(cells)) <= set("-"):
                continue
            tag = "th" if not rows else "td"
            rows.append("<tr>" + "".join(f"<{tag}>{c}</{tag}>" for c in cells) + "</tr>")
            continue
        if rows:
            body.append("<table>" + "".join(rows) + "</table>")
            rows = []
        if line.startswith("# "):
            body.append(f"<h1>{html.escape(line[2:])}</h1>")
        elif line.startswith("## "):
            body.append(f"<h2>{html.escape(line[3:])}</h2>")
        elif line.startswith("- "):
            body.append(f"<p>• {html.escape(line[2:])}</p>")
        elif line:
            body.append(f"<p>{html.escape(line)}</p>")
    if rows:
        body.append("<table>" + "".join(rows) + "</table>")
    style = ("body{font:14px/1.5 system-ui,Segoe UI,sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;color:#111}table{border-collapse:collapse;width:100%;margin:8px 0 18px}"
             "th,td{border:1px solid #ccc;padding:5px 8px;text-align:left;vertical-align:top}th{background:#f2f2f2}h2{margin-top:28px}")
    return f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>Vulnerability report</title><style>{style}</style></head><body>{''.join(body)}</body></html>"
