"""The local dashboard: the React page and a small JSON API, on this computer only (127.0.0.1)."""
from __future__ import annotations

import json
import mimetypes
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from . import report
from .scope import VulnScope
from .store import Store

DIST = Path(__file__).resolve().parent.parent / "web" / "dist"


def handler_for(db_path: str):
    class Handler(BaseHTTPRequestHandler):
        def send(self, code, body: bytes, kind: str = "application/json"):
            self.send_response(code)
            for k, v in (("Content-Type", kind), ("Content-Length", str(len(body))), ("X-Content-Type-Options", "nosniff"), ("X-Frame-Options", "DENY"),
                         ("Content-Security-Policy", "default-src 'self'; style-src 'self' 'unsafe-inline'"), ("Cache-Control", "no-store")):
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(body)

        def json(self, data, code=200):
            self.send(code, json.dumps(data).encode())

        def do_GET(self):  # noqa: N802
            path = self.path.split("?")[0]
            if path.startswith("/api/") or path == "/report":
                store = Store(db_path)
                try:
                    v = VulnScope(store)
                    if path == "/api/status":
                        return self.json(v.status())
                    if path == "/report":
                        return self.send(200, report.html_page(v).encode(), "text/html; charset=utf-8")
                    parts = path.split("/")
                    if len(parts) == 4 and parts[2] == "findings" and parts[3].isdigit():
                        f = v.finding(int(parts[3]))
                        return self.json(f) if f else self.json({"error": "not found"}, 404)
                    return self.json({"error": "not found"}, 404)
                finally:
                    store.close()
            file = (DIST / (path.lstrip("/") or "index.html")).resolve()
            if DIST in file.parents and file.is_file():
                return self.send(200, file.read_bytes(), mimetypes.guess_type(file.name)[0] or "application/octet-stream")
            self.send(404, b"Not found", "text/plain")

        def do_POST(self):  # noqa: N802
            # Changing a finding's status. The custom header can't be sent by another website's form.
            parts = self.path.split("/")
            if self.headers.get("X-VulnScope") != "1" or len(parts) != 5 or parts[1:3] != ["api", "findings"] or not parts[3].isdigit() or parts[4] != "status":
                return self.json({"error": "forbidden"}, 403)
            n = min(int(self.headers.get("Content-Length") or 0), 8192)
            try:
                body = json.loads(self.rfile.read(n) or b"{}")
            except ValueError:
                return self.json({"error": "bad request"}, 400)
            store = Store(db_path)
            try:
                VulnScope(store).set_status(int(parts[3]), str(body.get("status", "")), str(body.get("note", ""))[:1000])
            except ValueError as e:
                return self.json({"error": str(e)}, 400)
            finally:
                store.close()
            self.json({"ok": True})

        def log_message(self, *args):
            pass
    return Handler


def serve(db_path: str, port: int = 8770) -> None:
    print(f"VulnScope dashboard: http://127.0.0.1:{port}  (Ctrl+C to stop)")
    ThreadingHTTPServer(("127.0.0.1", port), handler_for(db_path)).serve_forever()
