"""VulnScope: versions and CVSS, reading inventories, scope enforcement and a real (local) scan, matching and
ranking, tracking findings until they're fixed, online lookups (with the network replaced), the report, the
dashboard API and the CLI."""
import json
import socket
import sys
import tempfile
import threading
import unittest
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from vulnscope import discover, inventory as inv, lab, report, vulndata  # noqa: E402
from vulnscope.__main__ import main  # noqa: E402
from vulnscope.scope import VulnScope, tier  # noqa: E402
from vulnscope.server import handler_for  # noqa: E402
from vulnscope.store import Store  # noqa: E402
from vulnscope.versions import cmp, cvss3, in_range, osv_affected  # noqa: E402


class VersionTest(unittest.TestCase):
    def test_compare(self):
        for a, b, want in [("1.2.10", "1.2.9", 1), ("8.9p1", "8.9", 1), ("2.0.0-rc1", "2.0.0", -1), ("1.2.0", "1.2", 0), ("1.0a1", "1.0b2", -1),
                           ("v1.18.0", "1.18", 0), ("3.0.3", "3.0.10", -1), ("1!2.0", "2.0", 0), ("4.17.21", "4.17.15", 1)]:
            self.assertEqual(cmp(a, b), want, (a, b))

    def test_ranges(self):
        self.assertTrue(in_range("1.18.0", start_incl="1.16.0", end_excl="1.20.1"))
        self.assertFalse(in_range("1.20.1", start_incl="1.16.0", end_excl="1.20.1"))
        self.assertTrue(in_range("8.2p1", end_excl="9.3p2"))
        aff = {"ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "1.0"}, {"fixed": "1.5"}, {"introduced": "2.0"}, {"last_affected": "2.3"}]}]}
        self.assertEqual([osv_affected(v, aff) for v in ("0.9", "1.2", "1.5", "2.3", "2.4")], [False, True, False, True, False])
        self.assertTrue(osv_affected("9.9", {"versions": ["9.9"]}))

    def test_cvss(self):
        self.assertEqual(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"), 9.8)
        self.assertEqual(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"), 10.0)
        self.assertEqual(cvss3("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N"), 5.5)
        self.assertEqual(cvss3("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N"), 0.0)
        self.assertIsNone(cvss3("AV:N/AC:L"))

    def test_tiers(self):
        self.assertEqual([tier(3, True), tier(9.1, False), tier(7, False), tier(4, False), tier(3.9, False)], ["fix now", "fix now", "this week", "this month", "plan"])


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        lab.make(self.dir)

    def tearDown(self):
        self.tmp.cleanup()

    def test_banners(self):
        self.assertEqual(inv.from_banner("SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.6"), ("openssh", "8.9p1"))
        self.assertEqual(inv.from_banner("HTTP/1.1 200 OK\r\nServer: nginx/1.18.0 (Ubuntu)\r\n"), ("nginx", "1.18.0"))
        self.assertEqual(inv.from_banner("220 (vsFTPd 3.0.3)"), ("vsftpd", "3.0.3"))
        self.assertEqual(inv.from_banner("HTTP/1.1 200 OK\r\nServer: Microsoft-IIS/10.0\r\n"), ("microsoft-iis", "10.0"))
        self.assertEqual(inv.from_banner("nothing here"), ("", ""))
        self.assertEqual(inv.cpe_for("OpenSSH", "8.2p1", "cpe:/a:openbsd:openssh:8.2p1"), ("openbsd", "openssh", "8.2p1"))
        self.assertEqual(inv.cpe_for("Apache httpd", "2.4.49"), ("apache", "http_server", "2.4.49"))

    def test_package_files(self):
        pk, loose = inv.read_packages(self.dir / "requirements.txt")
        self.assertEqual([(p.name, p.version) for p in pk], [("flask", "2.0.0"), ("requests", "2.31.0")])
        self.assertEqual(loose, ["jinja2"])
        pk, _ = inv.read_packages(self.dir / "package-lock.json")
        self.assertEqual({(p.ecosystem, p.name, p.version) for p in pk}, {("npm", "lodash", "4.17.15"), ("npm", "react", "19.2.0")})
        (self.dir / "old-lock.json").write_text(json.dumps({"lockfileVersion": 1, "dependencies": {"a": {"version": "1.0.0", "dependencies": {"b": {"version": "2.0.0"}}}}}), encoding="utf-8")
        self.assertEqual({p.name for p in inv.read_packages(self.dir / "old-lock.json")[0]}, {"a", "b"})
        (self.dir / "pip.json").write_text(json.dumps([{"name": "Django_REST", "version": "3.0"}]), encoding="utf-8")
        self.assertEqual(inv.read_packages(self.dir / "pip.json")[0][0].name, "django-rest")
        (self.dir / "poetry.lock").write_text('[[package]]\nname = "urllib3"\nversion = "1.26.0"\n', encoding="utf-8")
        self.assertEqual(inv.read_packages(self.dir / "poetry.lock")[0][0].version, "1.26.0")

    def test_nmap(self):
        svc = inv.nmap_xml((self.dir / "lab-nmap.xml").read_text(encoding="utf-8"))
        self.assertEqual([(s.host, s.port, s.product, s.version) for s in svc],
                         [("10.0.0.10", 22, "OpenSSH", "8.2p1"), ("10.0.0.10", 80, "nginx", "1.18.0"), ("10.0.0.5", 21, "vsftpd", "3.0.3"), ("10.0.0.5", 445, "Samba smbd", "4.13.2")])


class ScanTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.scope = Path(self.tmp.name) / "scope.txt"
        self.scope.write_text("127.0.0.1/32\n", encoding="utf-8")

    def tearDown(self):
        self.tmp.cleanup()

    def test_out_of_scope_is_refused_before_connecting(self):
        with mock.patch("socket.create_connection") as conn:
            with self.assertRaises(discover.OutOfScope):
                discover.scan("10.9.9.0/30", self.scope)
            conn.assert_not_called()
        empty = Path(self.tmp.name) / "empty.txt"
        empty.write_text("# nothing\n", encoding="utf-8")
        with self.assertRaises(discover.OutOfScope):
            discover.scan("127.0.0.1", empty)

    def test_scanning_local_services(self):
        ssh = socket.socket()
        ssh.bind(("127.0.0.1", 0))
        ssh.listen()

        def greet():
            c, _ = ssh.accept()
            c.sendall(b"SSH-2.0-OpenSSH_8.2p1 Ubuntu\r\n")
            c.close()
        threading.Thread(target=greet, daemon=True).start()

        class Web(BaseHTTPRequestHandler):
            def do_HEAD(self):  # noqa: N802
                self.send_response(200)
                self.send_header("Server", "nginx/1.18.0")
                self.end_headers()

            def version_string(self):
                return "nginx/1.18.0"

            def log_message(self, *a):
                pass
        web = ThreadingHTTPServer(("127.0.0.1", 0), Web)
        threading.Thread(target=web.serve_forever, daemon=True).start()
        try:
            with mock.patch.object(discover, "WEB_PORTS", {web.server_address[1]}):
                found = discover.scan("127.0.0.1", self.scope, [ssh.getsockname()[1], web.server_address[1]], delay=0)
            got = {(s.product, s.version) for s in found}
            self.assertEqual(got, {("openssh", "8.2p1"), ("nginx", "1.18.0")})
        finally:
            web.shutdown()
            web.server_close()
            ssh.close()


class MatchTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        lab.make(self.dir)
        self.store = Store(str(self.dir / "vs.db"))
        self.v = VulnScope(self.store)
        self.v.import_assets(self.dir / "assets.csv")
        self.v.add_services(inv.nmap_xml((self.dir / "lab-nmap.xml").read_text(encoding="utf-8")))
        self.v.add_packages("10.0.0.10", self.dir / "requirements.txt")
        self.v.add_packages("10.0.0.10", self.dir / "package-lock.json")
        vulndata.load_nvd(self.store, self.dir / "lab-nvd.json")
        vulndata.load_kev(self.store, self.dir / "lab-kev.json")
        vulndata.load_osv(self.store, self.dir / "osv")
        self.res = self.v.match()

    def tearDown(self):
        self.store.close()
        self.tmp.cleanup()

    def by(self):
        return {f["vuln"]: f for f in self.v.findings()}

    def test_matches_and_ranking(self):
        f = self.by()
        self.assertEqual(self.res["new"], 6)
        self.assertEqual(set(f), {"CVE-2099-10001", "CVE-2099-10002", "CVE-2099-10003", "CVE-2099-10004", "LAB-PY-2099-1", "LAB-JS-2099-1"})
        self.assertNotIn("CVE-2099-10005", f)  # only versions older than the one running
        self.assertNotIn("LAB-PY-2099-2", f)  # requests 2.31.0 is past the fix
        ng = f["CVE-2099-10002"]
        self.assertEqual((ng["kev"], ng["tier"], ng["fixed_in"], ng["priority"]), (1, "fix now", "1.20.1", 10.0))
        self.assertIn("used by ransomware", ng["evidence"]["known exploited"])
        self.assertEqual(f["LAB-PY-2099-1"]["kev"], 1)  # known exploited through its CVE alias
        self.assertEqual(f["LAB-PY-2099-1"]["cvss"], 8.1)  # scored from the vector
        self.assertEqual(f["CVE-2099-10004"]["tier"], "plan")  # 5.3 on an internal server
        self.assertEqual(f["CVE-2099-10001"]["version"], "8.2p1")
        self.assertEqual(self.v.findings()[0]["kev"], 1)  # known exploited first

    def test_upgrades_resolve_findings_and_regressions_reopen(self):
        self.v.add_services([inv.Service("10.0.0.10", 80, "tcp", "nginx", "1.24.0", "cpe:/a:f5:nginx:1.24.0", "", "nmap")])
        r = self.v.match()
        self.assertEqual(r["resolved"], 1)
        f = self.v.finding(self.by()["CVE-2099-10002"]["id"])
        self.assertEqual(f["status"], "fixed")
        self.assertEqual(f["history"][-1]["note"], "No longer detected: upgraded or removed.")
        self.v.add_services([inv.Service("10.0.0.10", 80, "tcp", "nginx", "1.18.0", "", "", "manual")])
        self.v.match()
        self.assertEqual(self.v.finding(f["id"])["status"], "open")

    def test_status_changes(self):
        fid = self.by()["CVE-2099-10003"]["id"]
        with self.assertRaises(ValueError):
            self.v.set_status(fid, "accepted")  # needs a reason
        self.v.set_status(fid, "accepted", "Only reachable from the office VLAN; replacing the server in March")
        self.v.match()
        self.assertEqual(self.v.finding(fid)["status"], "accepted")  # matching again doesn't undo a decision
        with self.assertRaises(ValueError):
            self.v.set_status(fid, "done")

    def test_report(self):
        md = report.markdown(self.v)
        self.assertIn("## Fix now", md)
        self.assertIn("upgrade to 1.20.1", md)
        page = report.html_page(self.v)
        self.assertIn("<table>", page)
        self.assertNotIn("<script", page)

    def test_dashboard_api(self):
        srv = ThreadingHTTPServer(("127.0.0.1", 0), handler_for(str(self.dir / "vs.db")))
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        try:
            st = json.load(urllib.request.urlopen(base + "/api/status"))
            self.assertEqual(st["tiers"]["fix now"], 3)
            fid = st["findings"][0]["id"]
            req = lambda h: urllib.request.Request(f"{base}/api/findings/{fid}/status", data=b'{"status": "in-progress", "note": "ticket 42"}', method="POST", headers=h)  # noqa: E731
            with self.assertRaises(urllib.error.HTTPError):
                urllib.request.urlopen(req({}))
            urllib.request.urlopen(req({"X-VulnScope": "1"}))
            self.assertEqual(json.load(urllib.request.urlopen(f"{base}/api/findings/{fid}"))["status"], "in-progress")
            self.assertIn(b"Vulnerability report", urllib.request.urlopen(base + "/report").read())
        finally:
            srv.shutdown()
            srv.server_close()


class OnlineTest(unittest.TestCase):
    def test_osv_and_nvd_lookups(self):
        osv_rec = json.loads(lab.files()["osv/LAB-PY-2099-1.json"])
        nvd = json.loads(lab.files()["lab-nvd.json"])

        def fake(url, data=None, headers=None):
            if url.endswith("/querybatch"):
                self.assertEqual(data["queries"][0], {"package": {"name": "flask", "ecosystem": "PyPI"}, "version": "2.0.0"})
                return {"results": [{"vulns": [{"id": "LAB-PY-2099-1"}]}, {}]}
            if "/vulns/" in url:
                return osv_rec
            self.assertIn("virtualMatchString=cpe%3A2.3%3Aa%3Aopenbsd%3Aopenssh%3A8.2p1", url)
            return {"resultsPerPage": 1, "totalResults": 1, "vulnerabilities": nvd["vulnerabilities"][:1]}
        store = Store(":memory:")
        with mock.patch.object(vulndata, "_get", side_effect=fake), mock.patch.object(vulndata.time, "sleep"):
            self.assertEqual(vulndata.osv_online(store, [inv.Package("PyPI", "flask", "2.0.0", "r"), inv.Package("PyPI", "requests", "2.31.0", "r")]), 1)
            self.assertEqual(vulndata.nvd_online(store, "openbsd", "openssh", "8.2p1"), 1)
            self.assertEqual(vulndata.nvd_online(store, "openbsd", "openssh", "8.2p1"), 0)  # cached for a day
        self.assertEqual({r["id"] for r in store.q("SELECT id FROM cves")}, {"LAB-PY-2099-1", "CVE-2099-10001"})
        store.close()


class CliTest(unittest.TestCase):
    def test_cli(self):
        with tempfile.TemporaryDirectory() as d:
            db = ["--db", str(Path(d) / "c.db")]
            self.assertEqual(main(["lab", d]), 0)
            self.assertEqual(main(db + ["assets", str(Path(d) / "assets.csv")]), 0)
            self.assertEqual(main(db + ["nmap", str(Path(d) / "lab-nmap.xml")]), 0)
            self.assertEqual(main(db + ["load", "nvd", str(Path(d) / "lab-nvd.json")]), 0)
            self.assertEqual(main(db + ["load", "kev", str(Path(d) / "lab-kev.json")]), 0)
            self.assertEqual(main(db + ["match"]), 2)  # something to fix now
            self.assertEqual(main(db + ["scan", "192.0.2.1", "--scope", str(Path(d) / "scope.txt")]), 3)  # refused: not in scope
            self.assertEqual(main(db + ["report", "--out", str(Path(d) / "r.md")]), 0)


if __name__ == "__main__":
    unittest.main()
