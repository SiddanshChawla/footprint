"""mitmproxy addon: log every flow as one JSON line (layer 3 of attribution).

Runs inside .venv-mitm, so it only imports mitmproxy and the standard library.

    mitmdump -s proxy/mitm_addon.py --set flowlog=run/mitm.jsonl \
             --set testsite_domain=cnstest.test --set testsite_port=8765 \
             --set connection_strategy=lazy

Records per flow: timing, method, URL, headers, decoded request body (base64,
truncated), response status/sizes, client-side TLS (Chrome <-> mitmproxy), and
the real upstream certificate chain. Upstream TLS version/cipher are recorded
but describe mitmproxy's own TLS stack, not Chrome's; use native runs or the
sslyze scan for those.

Requests to *.<testsite_domain> are answered by forwarding to the local test
server, so the controlled site looks like a normal HTTPS site to Chrome.
connection_strategy=lazy is required so mitmproxy doesn't try to resolve
those hosts before the request hook runs.
"""
from __future__ import annotations

import asyncio
import base64
import json
import time
import urllib.error
import urllib.request

from mitmproxy import ctx, http, tls

FORWARD_HEADERS = {"cookie", "user-agent", "content-type", "referer", "origin", "accept", "accept-language"}


def _cert_info(cert) -> dict:
    def safe(fn):
        try:
            return fn()
        except Exception:
            return None

    return {
        "subject": safe(lambda: [list(x) for x in cert.subject]),
        "issuer": safe(lambda: [list(x) for x in cert.issuer]),
        "cn": safe(lambda: cert.cn),
        "organization": safe(lambda: cert.organization),
        "notbefore": safe(lambda: cert.notbefore.isoformat()),
        "notafter": safe(lambda: cert.notafter.isoformat()),
        "altnames": safe(lambda: [str(getattr(a, "value", a)) for a in cert.altnames]),
        "serial": safe(lambda: str(cert.serial)),
        "sha256": safe(lambda: cert.fingerprint().hex()),
        "keyinfo": safe(lambda: list(cert.keyinfo)),
    }


def _conn_tls(conn) -> dict:
    return {
        "tls": bool(getattr(conn, "tls", False) or getattr(conn, "tls_established", False)),
        "tls_version": getattr(conn, "tls_version", None),
        "cipher": getattr(conn, "cipher", None),
        "sni": getattr(conn, "sni", None),
        "alpn": (conn.alpn.decode(errors="replace") if getattr(conn, "alpn", None) else None),
    }


class FlowLogger:
    def __init__(self):
        self.fh = None

    def load(self, loader):
        loader.add_option("flowlog", str, "", "JSONL output path for flow records")
        loader.add_option("testsite_domain", str, "cnstest.test", "Controlled test domain")
        loader.add_option("testsite_port", int, 8765, "Local test server port")
        loader.add_option("max_body_bytes", int, 1_000_000, "Max request body bytes stored per flow")

    def configure(self, updated):
        if "flowlog" in updated and ctx.options.flowlog:
            if self.fh:
                self.fh.close()
            self.fh = open(ctx.options.flowlog, "a", buffering=1)

    def _write(self, rec: dict) -> None:
        if self.fh:
            self.fh.write(json.dumps(rec, default=str) + "\n")

    def _is_testsite(self, host: str) -> bool:
        d = ctx.options.testsite_domain
        return host == d or host.endswith("." + d)

    # --- serve the controlled test site ---------------------------------------
    def _fetch_local(self, flow: http.HTTPFlow) -> http.Response:
        req = flow.request
        headers = {k: v for k, v in req.headers.items() if k.lower() in FORWARD_HEADERS}
        headers["Host"] = req.pretty_host
        headers["X-Cns-Scheme"] = req.scheme
        r = urllib.request.Request(
            f"http://127.0.0.1:{ctx.options.testsite_port}{req.path}",
            data=req.raw_content or None,
            headers=headers,
            method=req.method,
        )
        try:
            with urllib.request.urlopen(r, timeout=15) as resp:
                status, rh, body = resp.status, resp.headers.items(), resp.read()
        except urllib.error.HTTPError as e:
            status, rh, body = e.code, e.headers.items(), e.read()
        drop = {"content-length", "transfer-encoding", "connection", "server", "date"}
        headers = [(k.encode(), v.encode()) for k, v in rh if k.lower() not in drop]
        return http.Response.make(status, body, headers)

    async def request(self, flow: http.HTTPFlow):
        if self._is_testsite(flow.request.pretty_host):
            flow.metadata["served_locally"] = True
            try:
                flow.response = await asyncio.to_thread(self._fetch_local, flow)
            except Exception as e:
                flow.response = http.Response.make(502, f"testsite error: {e}".encode())

    # --- logging ----------------------------------------------------------------
    def _record(self, flow: http.HTTPFlow, error: str | None = None) -> dict:
        req, resp = flow.request, flow.response
        body = req.get_content(strict=False) or b""
        limit = ctx.options.max_body_bytes
        server = flow.server_conn
        return {
            "type": "http",
            "flow_id": flow.id,
            "ts_start": req.timestamp_start,
            "ts_end": (resp.timestamp_end if resp else None),
            "method": req.method,
            "url": req.pretty_url,
            "scheme": req.scheme,
            "host": req.pretty_host,
            "port": req.port,
            "http_version": req.http_version,
            "req_headers": [[k, v] for k, v in req.headers.items(multi=True)],
            "req_body_len": len(req.raw_content or b""),
            "req_body_b64": base64.b64encode(body[:limit]).decode(),
            "req_body_truncated": len(body) > limit,
            "status": (resp.status_code if resp else None),
            "resp_headers": ([[k, v] for k, v in resp.headers.items(multi=True)] if resp else None),
            "resp_body_len": (len(resp.raw_content or b"") if resp else None),
            "error": error,
            "served_locally": bool(flow.metadata.get("served_locally")),
            "client_tls": _conn_tls(flow.client_conn),
            "server_addr": (list(server.address) if server.address else None),
            "server_ip": (server.peername[0] if server.peername else None),
            "server_tls_mitm": _conn_tls(server),  # mitmproxy<->server, not Chrome's
            "server_certs": [_cert_info(c) for c in (server.certificate_list or [])],
            "is_websocket": flow.websocket is not None,
        }

    def response(self, flow: http.HTTPFlow):
        self._write(self._record(flow))

    def error(self, flow: http.HTTPFlow):
        self._write(self._record(flow, error=str(flow.error)))

    def websocket_message(self, flow: http.HTTPFlow):
        msg = flow.websocket.messages[-1]
        if msg.from_client:
            self._write({
                "type": "ws_out",
                "flow_id": flow.id,
                "ts": msg.timestamp,
                "url": flow.request.pretty_url,
                "host": flow.request.pretty_host,
                "is_text": msg.is_text,
                "payload_b64": base64.b64encode(msg.content[: ctx.options.max_body_bytes]).decode(),
            })

    def _tls_failed(self, data: tls.TlsData, side: str):
        self._write({
            "type": f"tls_failed_{side}",
            "ts": time.time(),
            "sni": data.context.client.sni,
            "server_addr": (list(data.context.server.address) if data.context.server.address else None),
            "error": str(data.conn.error),
        })

    def tls_failed_client(self, data: tls.TlsData):
        # Chrome rejected our cert (CA not trusted for this profile, or pinning).
        self._tls_failed(data, "client")

    def tls_failed_server(self, data: tls.TlsData):
        self._tls_failed(data, "server")

    def done(self):
        if self.fh:
            self.fh.close()
            self.fh = None


addons = [FlowLogger()]
