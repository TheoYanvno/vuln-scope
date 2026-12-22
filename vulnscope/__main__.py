"""python -m vulnscope <command>   (each takes --db, default vulnscope.db)

  assets FILE.csv                         import assets: host, name, owner, criticality, exposure, notes
  asset HOST [--criticality C] [--exposure internet|internal] [--name N] [--owner O]
  scan TARGET --scope FILE [--ports 22,80,443]    authorized hosts only: connect, read banners
  nmap FILE.xml                           import open ports from nmap -sV -oX
  service HOST PORT PRODUCT VERSION       record a service by hand
  packages HOST FILE                      requirements.txt, pip freeze, pip list --format=json, package-lock.json, poetry.lock
  load nvd FILE | load kev FILE | load osv DIR     vulnerability data from files
  match [--online]                        match everything (online: also ask NVD and osv.dev)
  findings [--status S] [--host H] [--tier T]
  show ID                                 one finding with its evidence and history
  status ID open|in-progress|fixed|accepted [--note TEXT]
  report [--html] [--out FILE]
  serve [--port 8770]                     the dashboard, on this computer only
  lab DIR                                 practice files (made-up 2099 records, not real vulnerabilities)
"""
from __future__ import annotations

import argparse
import json
import sys
import urllib.error

from . import discover, inventory as inv, lab, report, vulndata
from .scope import VulnScope
from .server import serve
from .store import Store


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="vulnscope", description="Asset and vulnerability management.")
    ap.add_argument("--db", default="vulnscope.db")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("assets").add_argument("file")
    a = sub.add_parser("asset")
    a.add_argument("host")
    a.add_argument("--name", default="")
    a.add_argument("--owner", default="")
    a.add_argument("--criticality", default="medium")
    a.add_argument("--exposure", default="internal")
    sc = sub.add_parser("scan")
    sc.add_argument("target")
    sc.add_argument("--scope", required=True, help="a file listing the addresses and networks you're authorized to scan")
    sc.add_argument("--ports")
    sub.add_parser("nmap").add_argument("file")
    sv = sub.add_parser("service")
    for x in ("host", "port", "product", "version"):
        sv.add_argument(x)
    pk = sub.add_parser("packages")
    pk.add_argument("host")
    pk.add_argument("file")
    ld = sub.add_parser("load")
    ld.add_argument("what", choices=["nvd", "kev", "osv"])
    ld.add_argument("path")
    m = sub.add_parser("match")
    m.add_argument("--online", action="store_true")
    fl = sub.add_parser("findings")
    fl.add_argument("--status", default="")
    fl.add_argument("--host", default="")
    fl.add_argument("--tier", default="")
    sub.add_parser("show").add_argument("id", type=int)
    st = sub.add_parser("status")
    st.add_argument("id", type=int)
    st.add_argument("status")
    st.add_argument("--note", default="")
    rp = sub.add_parser("report")
    rp.add_argument("--html", action="store_true")
    rp.add_argument("--out")
    s = sub.add_parser("serve")
    s.add_argument("--port", type=int, default=8770)
    sub.add_parser("lab").add_argument("dir")
    args = ap.parse_args(argv)
    sys.stdout.reconfigure(encoding="utf-8")
    if args.cmd == "lab":
        for p in lab.make(args.dir):
            print(f"Wrote {p}")
        return 0
    if args.cmd == "serve":
        serve(args.db, args.port)
        return 0
    store = Store(args.db)
    v = VulnScope(store)
    try:
        if args.cmd == "assets":
            print(f"{v.import_assets(args.file)} assets imported.")
        elif args.cmd == "asset":
            v.add_asset(args.host, args.name, args.owner, args.criticality, args.exposure)
            print(f"{args.host} saved.")
        elif args.cmd == "scan":
            ports = [int(p) for p in args.ports.split(",")] if args.ports else None
            found = discover.scan(args.target, args.scope, ports)
            v.add_services(found)
            for x in found:
                print(f"{x.host}:{x.port}  {x.product} {x.version}".rstrip())
            print(f"{len(found)} open services.")
        elif args.cmd == "nmap":
            with open(args.file, encoding="utf-8") as f:
                print(f"{v.add_services(inv.nmap_xml(f.read()))} services imported.")
        elif args.cmd == "service":
            v.add_services([inv.Service(args.host, int(args.port), "tcp", args.product, args.version)])
            print("Saved.")
        elif args.cmd == "packages":
            n, loose = v.add_packages(args.host, args.file)
            print(f"{n} pinned packages recorded for {args.host}." + (f" Not pinned, so not checked: {', '.join(loose)}." if loose else ""))
        elif args.cmd == "load":
            n = {"nvd": vulndata.load_nvd, "kev": vulndata.load_kev, "osv": vulndata.load_osv}[args.what](store, args.path)
            print(f"{n} {args.what.upper()} records loaded.")
        elif args.cmd == "match":
            if args.online:
                pk = v.packages()
                if pk:
                    print(f"osv.dev: {vulndata.osv_online(store, pk)} advisories for {len(pk)} packages.")
                for sv_ in store.q("SELECT DISTINCT product, version, cpe FROM services WHERE version != ''"):
                    vendor, product, version = inv.cpe_for(sv_["product"], sv_["version"], sv_["cpe"])
                    if vendor and product:
                        print(f"NVD: {vulndata.nvd_online(store, inv.vendor(vendor), product, version)} records for {product} {version}.")
            r = v.match()
            print(f"{r['new']} new findings, {r['resolved']} no longer detected (marked fixed), {r['open']} open.")
            return 2 if store.q("SELECT 1 FROM findings WHERE status = 'open' AND tier = 'fix now'") else 0
        elif args.cmd == "findings":
            for f in v.findings(args.status, args.host, args.tier):
                print(f"#{f['id']:<4} {f['tier']:10} {f['priority']:4} {'KEV ' if f['kev'] else '    '}{f['host']:15} {f['target']} {f['version']}  {f['vuln']}  {f['status']}")
        elif args.cmd == "show":
            f = v.finding(args.id)
            print(json.dumps(f, indent=2) if f else "No such finding.")
        elif args.cmd == "status":
            v.set_status(args.id, args.status, args.note)
            print(f"Finding {args.id}: {args.status}.")
        elif args.cmd == "report":
            text = report.html_page(v) if args.html else report.markdown(v)
            if args.out:
                with open(args.out, "w", encoding="utf-8") as f:
                    f.write(text)
                print(f"Wrote {args.out}.")
            else:
                print(text)
    except discover.OutOfScope as e:
        print(f"Refused: {e}", file=sys.stderr)
        return 3
    except (OSError, ValueError, urllib.error.URLError) as e:
        print(f"Error: {e}", file=sys.stderr)
        return 1
    finally:
        store.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
