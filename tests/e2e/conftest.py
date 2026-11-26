"""Browser-test fixtures: a real HTTP server that serves the PWA with the production security headers and
routes /api/* to the real `Service` handlers (offline scanner), plus a headless Chrome via Playwright."""
import http.server
import json
import os
import shutil
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from app import alerts
from app.scanner import ScanConfig
from app.service import SECURITY_HEADERS, Service, Settings

PWA_DIR = Path(__file__).resolve().parents[2] / "pwa"
TOKEN = "e2e-token"


def _make_handler(svc):
    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(PWA_DIR), **k)

        def end_headers(self):
            for k, v in SECURITY_HEADERS.items():
                self.send_header(k, v)
            if self.path.split("?")[0] in ("/", "/index.html", "/sw.js", "/manifest.json"):
                self.send_header("Cache-Control", "no-cache")
            super().end_headers()

        def log_message(self, *a):
            pass

        def _json(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            u = urlsplit(self.path)
            tok = self.headers.get("X-API-Token")
            if u.path == "/api/alerts":
                limit = int(parse_qs(u.query).get("limit", ["50"])[0])
                return self._json(*svc.alerts_list(tok, limit))
            if u.path == "/api/overview":
                return self._json(*svc.overview(tok))
            if u.path == "/api/whoami":
                return self._json(*svc.whoami(tok, "203.0.113.7"))
            return super().do_GET()

        def do_POST(self):
            if self.path == "/api/scan":
                body = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
                return self._json(*svc.scan(body.get("text", ""), self.headers.get("X-API-Token"), "127.0.0.1"))
            self._json(404, {"error": "not found"})

    return Handler


@pytest.fixture(scope="session")
def server(tmp_path_factory):
    db = str(tmp_path_factory.mktemp("db") / "alerts.db")
    svc = Service(Settings(api_token=TOKEN, agent_token="a", db_path=db, rate_per_min=1000), ScanConfig(online=False))
    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _make_handler(svc))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield {"url": f"http://127.0.0.1:{srv.server_address[1]}", "svc": svc, "db": db}
    srv.shutdown()


@pytest.fixture()
def fresh_alerts(server):
    import sqlite3
    with sqlite3.connect(server["db"]) as c:
        c.execute("DROP TABLE IF EXISTS alerts")
        c.execute("DROP TABLE IF EXISTS daily_scans")
    return server["db"]


@pytest.fixture(scope="session")
def browser():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        kw = {"headless": True, "args": ["--no-sandbox"]}
        exe = os.environ.get("CHROME_PATH") or shutil.which("google-chrome") or shutil.which("chromium")
        if exe:
            kw["executable_path"] = exe
        try:
            b = p.chromium.launch(**kw)
        except Exception as e:  # pragma: no cover
            pytest.skip(f"no browser available: {e}")
        yield b
        b.close()


MOBILE = dict(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)


@pytest.fixture()
def ctx(browser, server):
    c = browser.new_context(**MOBILE)
    # The PWA reads the API token from localStorage; pre-seed it like the user's Settings dialog would.
    c.add_init_script(f"try{{localStorage.setItem('msc_token','{TOKEN}')}}catch(e){{}}")
    yield c
    c.close()


@pytest.fixture()
def page(ctx, server):
    p = ctx.new_page()
    p.errors = []
    p.on("console", lambda m: p.errors.append(m.text) if m.type == "error" else None)
    p.on("pageerror", lambda e: p.errors.append(str(e)))
    return p
