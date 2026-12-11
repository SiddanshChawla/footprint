"""Local server for the controlled test site (*.cnstest.test).

Serves:
  shop. / checkout. / login. / search. / news.<domain>   canary-seeded pages
  gt.<domain>  /beacon /collect /pixel.gif               ground-truth sinks

One port speaks both HTTP and HTTPS (the first byte of each connection is
peeked; 0x16 means a TLS ClientHello). In native mode Chrome reaches this
server through --host-resolver-rules; in mitm mode the proxy addon forwards
requests here over plain HTTP with an X-Cns-Scheme header.

Every request is appended to the active run's testsite.jsonl. Those server-side
receipts are the ground truth for attribution validation.

Standalone: .venv/bin/python -m testpages.server
"""
from __future__ import annotations

import base64
import json
import re
import socket
import ssl
import threading
import time
from html import escape
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from string import Template
from urllib.parse import parse_qs, urlsplit

TEMPLATES = Path(__file__).parent / "templates"
CANARY_RE = re.compile(r"cns[0-9a-f]{16}")
PIXEL = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
PAGES = {
    "shop": ("shop.html", "SoundCo Store"),
    "checkout": ("checkout.html", "Checkout"),
    "login": ("login.html", "Sign in"),
    "search": ("search.html", "Search"),
    "news": ("news.html", "Daily News"),
}
_local = threading.local()


def _tpl(name: str) -> Template:
    return Template((TEMPLATES / name).read_text())


def _filler(canary: str) -> str:
    paras = [
        f"<p>Section {i + 1}. Customers often compare battery life, comfort, and noise "
        f"cancellation before buying. Reviews mention sound quality and fit.</p>"
        for i in range(20)
    ]
    paras.append(f"<p>Footer reference {canary}.</p>")
    return "\n".join(paras)


class Handler(BaseHTTPRequestHandler):
    server: "TestSiteServer"
    server_version = "CNSTestSite/1.0"

    def log_message(self, fmt, *args):  # silence default stderr logging
        pass

    # --- helpers -----------------------------------------------------------
    def _scheme(self) -> str:
        return self.headers.get("X-Cns-Scheme") or getattr(_local, "scheme", "http")

    def _host(self) -> str:
        return (self.headers.get("Host") or "").split(":")[0].lower()

    def _send(self, status: int, body: bytes = b"", ctype: str = "text/html; charset=utf-8",
              extra: dict | None = None) -> None:
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _record(self, body: bytes) -> None:
        url = urlsplit(self.path)
        self.server.log({
            "ts": time.time(),
            "scheme": self._scheme(),
            "host": self._host(),
            "method": self.command,
            "path": url.path,
            "query": {k: v[0] if len(v) == 1 else v for k, v in parse_qs(url.query).items()},
            "headers": {k: v for k, v in self.headers.items() if k.lower() != "x-cns-scheme"},
            "body": body[:65536].decode("utf-8", "replace"),
            "via_proxy": "X-Cns-Scheme" in self.headers,
        })

    # --- routing -----------------------------------------------------------
    def _handle(self) -> None:
        length = int(self.headers.get("Content-Length") or 0)
        body = self.rfile.read(length) if length else b""
        self._record(body)

        host = self._host()
        domain = self.server.domain
        if not host.endswith("." + domain):
            return self._send(404, b"unknown host")
        site = host[: -len(domain) - 1]
        url = urlsplit(self.path)

        if site == "gt":
            cors = {"Access-Control-Allow-Origin": "*", "Access-Control-Allow-Headers": "*"}
            if url.path == "/pixel.gif":
                return self._send(200, PIXEL, "image/gif", cors)
            return self._send(204, extra=cors)

        if site not in PAGES:
            return self._send(404, b"unknown site")
        if url.path == "/favicon.ico":
            return self._send(404)

        m = CANARY_RE.search(self.path) or CANARY_RE.search(self.headers.get("Referer", ""))
        canary = m.group(0) if m else "cnsnone"
        template, title = PAGES[site]
        if self.command == "POST" and url.path == "/submit":
            template = "submitted.html"
        query = parse_qs(url.query).get("q", [""])[0]
        fields = {"canary": canary, "testsite": domain, "site": site, "query": escape(query)}
        content = _tpl(template).substitute(fields)
        page = _tpl("base.html").substitute(
            fields, title=escape(title), content=content, filler=_filler(canary)
        )
        secure = "; Secure" if self._scheme() == "https" else ""
        # Host-only cookie, so it isn't sent to the gt. sink (would look like a leak).
        cookie = f"cns_uid={canary}; Path=/; SameSite=Lax{secure}"
        return self._send(200, page.encode(), extra={"Set-Cookie": cookie})

    do_GET = do_POST = do_HEAD = _handle

    def do_OPTIONS(self):
        self._record(b"")
        self._send(204, extra={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        })


class TestSiteServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, port: int, domain: str, cert: Path, key: Path):
        self.domain = domain
        self.ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ssl_ctx.load_cert_chain(str(cert), str(key))
        self.ssl_ctx.set_alpn_protocols(["http/1.1"])
        self.log_path: Path | None = None
        self._lock = threading.Lock()
        super().__init__(("127.0.0.1", port), Handler)

    def set_log(self, path: Path | None) -> None:
        with self._lock:
            self.log_path = path

    def log(self, record: dict) -> None:
        with self._lock:
            if self.log_path is None:
                return
            with open(self.log_path, "a") as f:
                f.write(json.dumps(record) + "\n")

    def finish_request(self, request, client_address):
        request.settimeout(30)
        try:
            first = request.recv(1, socket.MSG_PEEK)
        except OSError:
            return
        _local.scheme = "http"
        conn = request
        if first == b"\x16":
            try:
                conn = self.ssl_ctx.wrap_socket(request, server_side=True)
            except (ssl.SSLError, OSError):
                return
            _local.scheme = "https"
        try:
            self.RequestHandlerClass(conn, client_address, self)
        except (ConnectionError, ssl.SSLError, TimeoutError):
            pass
        finally:
            if conn is not request:
                try:
                    conn.close()
                except OSError:
                    pass

    def start_background(self) -> threading.Thread:
        t = threading.Thread(target=self.serve_forever, name="testsite", daemon=True)
        t.start()
        return t


def start_testsite(settings: dict) -> TestSiteServer:
    from common.certs import ensure_testsite_cert
    from common.config import path_setting

    domain = settings["testsite"]["domain"]
    cert, key = ensure_testsite_cert(path_setting(settings, "certs"), domain)
    server = TestSiteServer(settings["testsite"]["port"], domain, cert, key)
    server.start_background()
    return server


if __name__ == "__main__":
    from common.config import load_settings, path_setting

    s = load_settings()
    srv = start_testsite(s)
    log = path_setting(s, "data_raw") / "testsite_standalone.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    srv.set_log(log)
    print(f"Serving *.{srv.domain} on 127.0.0.1:{s['testsite']['port']} (http+https), logging to {log}")
    try:
        while True:
            time.sleep(3600)
    except KeyboardInterrupt:
        srv.shutdown()
