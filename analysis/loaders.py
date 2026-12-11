"""Parsers for one run directory's raw logs -> pandas DataFrames.

  parse_netlog(path)  -> (requests, sockets, proxy)    layer 1
  load_cdp(path)      -> requests               layer 2
  load_mitm(path)     -> (flows, ws_messages)   layer 3
  load_phases(path)   -> phase intervals
"""
from __future__ import annotations

import json
import re
from collections import defaultdict
from pathlib import Path

import pandas as pd
from cryptography import x509
from cryptography.x509.oid import NameOID

from analysis.tls_security import chain_from_pems

EXT_RE = re.compile(r"chrome-extension://([a-p]{32})")

# IANA cipher suite and group codes seen in Chrome NetLog SSL_CONNECT events.
CIPHER_SUITES = {
    0x1301: "TLS_AES_128_GCM_SHA256", 0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC02B: "ECDHE-ECDSA-AES128-GCM-SHA256", 0xC02C: "ECDHE-ECDSA-AES256-GCM-SHA384",
    0xC02F: "ECDHE-RSA-AES128-GCM-SHA256", 0xC030: "ECDHE-RSA-AES256-GCM-SHA384",
    0xCCA8: "ECDHE-RSA-CHACHA20-POLY1305", 0xCCA9: "ECDHE-ECDSA-CHACHA20-POLY1305",
    0xC013: "ECDHE-RSA-AES128-SHA", 0xC014: "ECDHE-RSA-AES256-SHA",
    0xC009: "ECDHE-ECDSA-AES128-SHA", 0xC00A: "ECDHE-ECDSA-AES256-SHA",
    0x009C: "RSA-AES128-GCM-SHA256", 0x009D: "RSA-AES256-GCM-SHA384",
    0x002F: "RSA-AES128-SHA", 0x0035: "RSA-AES256-SHA", 0x000A: "RSA-3DES-EDE-CBC-SHA",
}
GROUPS = {0x11EC: "X25519MLKEM768", 0x6399: "X25519Kyber768Draft00", 29: "X25519", 23: "P-256", 24: "P-384"}


def ext_id_of(url) -> str | None:
    if not isinstance(url, str):  # None / NaN
        return None
    m = EXT_RE.search(url)
    return m.group(1) if m else None


def _read_json_tolerant(path: Path) -> dict:
    """NetLog files from a crashed/killed Chrome lack the closing ']}'."""
    text = path.read_text(errors="replace")
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        pass
    body = text.rstrip().rstrip(",")
    for suffix in ("]}", "}]}", "]}]}"):
        try:
            return json.loads(body + suffix)
        except json.JSONDecodeError:
            continue
    cut = body.rfind("},\n")  # drop a partially written final event
    return json.loads(body[: cut + 1] + "]}")


def _name_attr(name: x509.Name, oid) -> str | None:
    vals = name.get_attributes_for_oid(oid)
    return vals[0].value if vals else None


def cert_summary(pems: list[str]) -> dict:
    """Leaf subject/issuer and validity from a PEM chain (leaf first), plus the whole
    chain as JSON records (CA names, keys, weak-key check) for tls_security."""
    if not pems:
        return {}
    try:
        leaf = x509.load_pem_x509_certificate(pems[0].encode())
    except ValueError:
        return {}
    return {
        "cert_subject_cn": _name_attr(leaf.subject, NameOID.COMMON_NAME),
        "cert_issuer_cn": _name_attr(leaf.issuer, NameOID.COMMON_NAME),
        "cert_issuer_org": _name_attr(leaf.issuer, NameOID.ORGANIZATION_NAME),
        "cert_not_before": leaf.not_valid_before_utc.isoformat(),
        "cert_not_after": leaf.not_valid_after_utc.isoformat(),
        "cert_lifetime_days": (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days,
        "cert_chain_len": len(pems),
        "cert_chain": chain_from_pems(tuple(pems)),
    }


# --------------------------------------------------------------------------- NetLog
def netlog_proxy(d: dict, ev: dict, ts) -> pd.DataFrame:
    """Proxy settings Chrome used: every PROXY_CONFIG_CHANGED (an extension calling
    chrome.proxy.settings.set shows up here) and how many requests resolved to each
    proxy. A VPN/proxy extension that routes around mitmproxy is visible as
    resolutions to anything other than our proxy."""
    rows, resolved = [], defaultdict(int)
    for e in d.get("events", []):
        t = ev.get(e["type"])
        if t == "PROXY_CONFIG_CHANGED":
            rows.append({"ts": ts(e), "kind": "config", "value": json.dumps(e.get("params", {}).get("new_config"),
                                                                             sort_keys=True), "n": 1})
        elif t == "PROXY_RESOLUTION_SERVICE_RESOLVED_PROXY_LIST":
            resolved[str(e.get("params", {}).get("proxy_info"))] += 1
    rows += [{"ts": None, "kind": "resolved", "value": k, "n": n} for k, n in resolved.items()]
    return pd.DataFrame(rows, columns=["ts", "kind", "value", "n"])


def parse_netlog(path: Path) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    d = _read_json_tolerant(path)
    c = d["constants"]
    ev = {v: k for k, v in c["logEventTypes"].items()}
    st = {v: k for k, v in c["logSourceType"].items()}
    offset = int(c.get("timeTickOffset", 0))
    by_src: dict[int, list[dict]] = defaultdict(list)
    for e in d.get("events", []):
        by_src[e["source"]["id"]].append(e)

    def ts(e) -> float:
        return (int(e["time"]) + offset) / 1000.0

    def stype(sid: int) -> str | None:
        evs = by_src.get(sid)
        return st.get(evs[0]["source"]["type"]) if evs else None

    # Sockets with TLS: host from the connect job's group_id, real remote addr.
    sockets = []
    for sid, evs in by_src.items():
        if stype(sid) != "SOCKET":
            continue
        ssl_end = next((e for e in evs if ev[e["type"]] == "SSL_CONNECT" and e["phase"] == 2
                        and "version" in e.get("params", {})), None)
        if ssl_end is None:
            continue
        p = ssl_end["params"]
        host = remote = None
        alive = next((e for e in evs if ev[e["type"]] == "SOCKET_ALIVE"), None)
        dep = (alive or {}).get("params", {}).get("source_dependency", {}).get("id")
        for e in by_src.get(dep, []):
            gid = e.get("params", {}).get("group_id")
            if gid:
                m = re.match(r"(?:\w+://)?([^:/ <]+)", gid.split(" ")[0].split("://")[-1])
                host = m.group(1) if m else None
                break
        tcp_end = next((e for e in evs if ev[e["type"]] == "TCP_CONNECT" and e["phase"] == 2), None)
        if tcp_end:
            remote = tcp_end.get("params", {}).get("remote_address")
        certs = next((e["params"].get("certificates", []) for e in evs
                      if ev[e["type"]] == "SSL_CERTIFICATES_RECEIVED"), [])
        cs = p.get("cipher_suite")
        grp = p.get("key_exchange_group")
        sockets.append({
            "socket_id": sid, "ts": ts(ssl_end), "host": host, "remote_address": remote,
            "tls_version": p.get("version"), "cipher_suite_id": cs,
            "cipher_suite": CIPHER_SUITES.get(cs, f"0x{cs:04X}" if isinstance(cs, int) else None),
            "key_exchange_group": GROUPS.get(grp, grp), "alpn": p.get("next_proto"),
            "is_resumed": p.get("is_resumed"), "ech": p.get("encrypted_client_hello"),
            **cert_summary(certs),
        })

    # URL requests: one row per URL_REQUEST_START_JOB (redirect hops are rows).
    rows = []
    for sid, evs in by_src.items():
        if stype(sid) != "URL_REQUEST":
            continue
        names = {ev[e["type"]] for e in evs}
        sent = any(n.startswith(("HTTP_TRANSACTION_SEND_REQUEST", "HTTP_TRANSACTION_HTTP2_SEND",
                                 "HTTP_TRANSACTION_QUIC_SEND", "HTTP_TRANSACTION_SEND_TUNNEL"))
                   for n in names)
        alive = next((e for e in evs if ev[e["type"]] == "REQUEST_ALIVE" and e["phase"] == 1), {})
        alive_end = next((e for e in evs if ev[e["type"]] == "REQUEST_ALIVE" and e["phase"] == 2), {})
        socket_ids = []
        for e in evs:
            if ev[e["type"]] == "HTTP_STREAM_REQUEST_BOUND_TO_JOB":
                job = e["params"]["source_dependency"]["id"]
                socket_ids += [x["params"]["source_dependency"]["id"] for x in by_src.get(job, [])
                               if ev[x["type"]] == "SOCKET_POOL_BOUND_TO_SOCKET"]
        hops = [e for e in evs if ev[e["type"]] == "URL_REQUEST_START_JOB" and e["phase"] == 1]
        statuses = [e["params"]["headers"][0] for e in evs
                    if ev[e["type"]] == "HTTP_TRANSACTION_READ_RESPONSE_HEADERS" and e.get("params", {}).get("headers")]
        for i, e in enumerate(hops):
            p = e.get("params", {})
            init = p.get("initiator")
            rows.append({
                "nl_source_id": sid, "hop": i, "ts": ts(e),
                "url": p.get("url"), "method": p.get("method"),
                "initiator": None if init in (None, "not an origin", "null") else init,
                "request_type": p.get("request_type"), "load_flags": p.get("load_flags"),
                "traffic_annotation": alive.get("params", {}).get("traffic_annotation"),
                "status_line": statuses[i] if i < len(statuses) else None,
                "net_error": alive_end.get("params", {}).get("net_error"),
                "sent_to_network": sent,
                "socket_id": socket_ids[0] if socket_ids else None,
            })
    return pd.DataFrame(rows), pd.DataFrame(sockets), netlog_proxy(d, ev, ts)


# --------------------------------------------------------------------------- CDP
def _stack_urls(stack: dict | None) -> list[str]:
    urls = []
    while stack:
        urls += [f.get("url", "") for f in stack.get("callFrames", [])]
        stack = stack.get("parent")
    return [u for u in urls if u]


def _tab_of(targets: dict[str, tuple[str, str | None]]) -> dict[str, str]:
    """targetId -> targetId of the top-level tab (page target) it lives in, following
    iframe parentFrameId links. Targets whose chain leaves the known targets (an in-process
    parent frame) or ends at a non-page target are left out."""
    out: dict[str, str] = {}
    for tid in targets:
        cur, seen = tid, set()
        while cur in targets and cur not in seen:
            seen.add(cur)
            ttype, parent = targets[cur]
            if ttype == "page":
                out[tid] = cur
                break
            cur = parent
    return out


def load_cdp(path: Path) -> pd.DataFrame:
    reqs: dict[tuple, dict] = {}
    hop_count: dict[tuple, int] = defaultdict(int)
    targets: dict[str, tuple[str, str | None]] = {}  # targetId -> (type, parentFrameId)
    if not path.exists():
        return pd.DataFrame()
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            m, p = r["method"], r.get("params", {})
            if m == "Target.attachedToTarget":
                t = p.get("targetInfo") or {}
                if t.get("targetId"):
                    targets[t["targetId"]] = (t.get("type"), t.get("parentFrameId"))
                continue
            if not m.startswith("Network."):
                continue
            key = (r.get("session"), p.get("requestId"))
            if m == "Network.requestWillBeSent":
                hop = hop_count[key]
                hop_count[key] += 1
                req = p.get("request", {})
                init = p.get("initiator", {})
                stack_urls = _stack_urls(init.get("stack"))
                stack_exts = [x for x in dict.fromkeys(ext_id_of(u) for u in stack_urls + [init.get("url")]) if x]
                post = req.get("postData")
                if post is None and req.get("postDataEntries"):
                    post = "".join(x.get("bytes", "") for x in req["postDataEntries"])
                reqs[key + (hop,)] = {
                    "cdp_session": r.get("session"), "cdp_request_id": p.get("requestId"), "hop": hop,
                    "ts": p.get("wallTime") or r["t"], "url": req.get("url"), "method": req.get("method"),
                    "resource_type": p.get("type"), "document_url": p.get("documentURL"),
                    "target_type": r.get("target_type"), "target_url": r.get("target_url"),
                    "target_ext": ext_id_of(r.get("target_url")), "target_id": r.get("target_id"),
                    "initiator_type": init.get("type"), "initiator_url": init.get("url"),
                    "stack_ext_ids": ",".join(stack_exts) or None,
                    "stack_top_url": stack_urls[0] if stack_urls else None,
                    # outermost caller across the async parent chain: who started it
                    "stack_root_url": next((u for u in reversed(stack_urls) if u), None),
                    "has_post_data": bool(req.get("hasPostData")), "post_data": post,
                }
            else:
                hop = hop_count.get(key, 1) - 1
                row = reqs.get(key + (hop,))
                if row is None:
                    continue
                if m == "Network.responseReceived":
                    resp = p.get("response", {})
                    sec = resp.get("securityDetails") or {}
                    row.update({
                        "status": resp.get("status"), "remote_ip": resp.get("remoteIPAddress"),
                        "protocol": resp.get("protocol"), "from_cache": resp.get("fromDiskCache"),
                        "sec_protocol": sec.get("protocol"), "sec_cipher": sec.get("cipher"),
                        "sec_key_exchange": sec.get("keyExchange") or sec.get("keyExchangeGroup"),
                        "sec_issuer": sec.get("issuer"), "sec_subject": sec.get("subjectName"),
                        "sec_valid_from": sec.get("validFrom"), "sec_valid_to": sec.get("validTo"),
                    })
                elif m == "Network.loadingFinished":
                    row["encoded_bytes"] = p.get("encodedDataLength")
                elif m == "Network.loadingFailed":
                    row["error_text"] = p.get("errorText")
                    row["blocked_reason"] = p.get("blockedReason")
    df = pd.DataFrame(list(reqs.values()))
    if len(df):
        # Top-level tab each request came from; attribute.py uses it to separate the crawler's
        # own tab from tabs the extension opened (onboarding / welcome pages).
        df["tab_id"] = df["target_id"].map(_tab_of(targets))
    return df


# --------------------------------------------------------------------------- mitmproxy
def load_mitm(path: Path) -> tuple[pd.DataFrame, pd.DataFrame]:
    flows, ws = [], []
    if not path.exists():
        return pd.DataFrame(), pd.DataFrame()
    with open(path) as f:
        for line in f:
            r = json.loads(line)
            if r["type"] == "http":
                leaf = (r.get("server_certs") or [{}])[0]
                issuer = dict((k, v) for k, v in (leaf.get("issuer") or []))
                flows.append({
                    "mitm_flow_id": r["flow_id"], "ts": r["ts_start"], "url": r["url"],
                    "method": r["method"], "scheme": r["scheme"], "host": r["host"],
                    "status": r["status"], "error": r["error"],
                    "req_bytes": r["req_body_len"], "resp_bytes": r["resp_body_len"],
                    "req_headers": json.dumps(r["req_headers"]), "req_body_b64": r["req_body_b64"],
                    "served_locally": r["served_locally"], "server_ip": r.get("server_ip"),
                    "mitm_upstream_tls": (r.get("server_tls_mitm") or {}).get("tls_version"),
                    "mitm_cert_issuer_org": issuer.get("O") or issuer.get("organizationName"),
                    "mitm_cert_issuer_cn": issuer.get("CN") or issuer.get("commonName"),
                    "mitm_cert_notbefore": leaf.get("notbefore"), "mitm_cert_notafter": leaf.get("notafter"),
                    "mitm_cert_chain_len": len(r.get("server_certs") or []),
                })
            elif r["type"] == "ws_out":
                ws.append({"mitm_flow_id": r["flow_id"], "ts": r["ts"], "url": r["url"],
                           "host": r["host"], "payload_b64": r["payload_b64"]})
            elif r["type"].startswith("tls_failed"):
                flows.append({"mitm_flow_id": None, "ts": r["ts"], "url": None, "host": r.get("sni"),
                              "error": f"{r['type']}: {r['error']}"})
    return pd.DataFrame(flows), pd.DataFrame(ws)


# --------------------------------------------------------------------------- activity log
# Chrome extensions::Action::ActionType
ACTION_TYPES = {0: "api_call", 1: "api_event", 3: "content_script", 4: "dom_access",
                5: "dom_event", 6: "web_request"}
WINDOWS_EPOCH_OFFSET_S = 11_644_473_600  # Chrome base::Time counts µs since 1601-01-01


def load_activity(path: Path) -> pd.DataFrame:
    """Extension activity log (activitylog_full, written with
    --enable-extension-activity-log-testing). For DOM-triggered resource loads
    (api_name=blinkRequestResource) args is ["<ResourceType>", "<url>"]; those
    rows become res_type/res_url so attribute.py can label injected resources."""
    if not path.exists():
        return pd.DataFrame()
    import sqlite3

    con = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    try:
        df = pd.read_sql_query(
            "select extension_id, time, action_type, api_name, args, page_url, arg_url, other from activitylog_full",
            con,
        )
    except Exception:
        return pd.DataFrame()
    finally:
        con.close()
    if df.empty:
        return df
    df["ts"] = df["time"] / 1e6 - WINDOWS_EPOCH_OFFSET_S
    df["action"] = df["action_type"].map(ACTION_TYPES).fillna(df["action_type"].astype(str))

    def resource(args):
        try:
            a = json.loads(args) if isinstance(args, str) else None
        except json.JSONDecodeError:
            return None, None
        if isinstance(a, list) and len(a) >= 2 and isinstance(a[1], str):
            return a[0], a[1]
        return None, None

    res = [resource(a) if n == "blinkRequestResource" else (None, None) for a, n in zip(df["args"], df["api_name"])]
    df["res_type"] = [r[0] for r in res]
    df["res_url"] = [r[1] for r in res]
    return df.drop(columns=["time"]).rename(columns={"extension_id": "ext_id_activity"})


# --------------------------------------------------------------------------- phases
def load_phases(path: Path) -> pd.DataFrame:
    """Intervals [start, end) labeled with phase and page."""
    events = [json.loads(ln) for ln in open(path)] if path.exists() else []
    marks = []
    for e in events:
        if e["event"] == "phase_start" and e["phase"] in ("install_idle", "post_idle"):
            marks.append((e["ts"], e["phase"], None, None))
        elif e["event"] == "page_start":
            marks.append((e["ts"], "browse", e["page_idx"], e["page"]))
    marks.sort()
    rows = [{"start": 0.0, "phase": "startup", "page_idx": None, "page": None}]
    rows += [{"start": t, "phase": ph, "page_idx": idx, "page": pg} for t, ph, idx, pg in marks]
    return pd.DataFrame(rows)


def load_meta(run_dir: Path) -> dict:
    return json.loads((run_dir / "meta.json").read_text())
