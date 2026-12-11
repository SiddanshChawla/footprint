"""Per-extension analysis for the dashboard.

analyze_extension() runs the same pipeline as `make analyze`, restricted to
one extension's runs plus all baseline runs (needed for the baseline diff),
and returns a JSON-ready payload. Results are also written to
data/processed/dashboard/<ext_id>.json so they survive a server restart.
"""
from __future__ import annotations

import json
import math
import re
import threading
import time
from pathlib import Path

import pandas as pd

from analysis.attribute import add_trackers, apply_diff, label_run
from analysis.first_party import add_party, first_party_info
from analysis.leaks import IDLE_PHASES, find_leaks, strict_leak
from analysis.metrics import domains_table, per_extension
from analysis.normalize import load_run_tables, meta_row
from analysis.proxy_check import proxy_summary
from analysis.tls_security import SEVERITY_RANK, assess_scan, chain_findings, grade, negotiated_findings
from common.config import load_extensions, path_setting

EXT_ID_RE = re.compile(r"\b([a-p]{32})\b")
EXT_LABELS = r"ext-|diff-only"
_lock = threading.Lock()                     # one analysis at a time (shared caches)
_label_cache: dict[str, pd.DataFrame] = {}    # run_id -> labeled requests (runs are immutable)


def parse_extension_id(text: str) -> str | None:
    """Extension ID from a Chrome Web Store URL or a bare ID."""
    m = EXT_ID_RE.search((text or "").strip().lower())
    return m.group(1) if m else None


def results_dir(settings: dict) -> Path:
    d = path_setting(settings, "data_processed") / "dashboard"
    d.mkdir(parents=True, exist_ok=True)
    return d


def all_run_metas(settings: dict) -> list[dict]:
    metas = []
    for p in sorted(path_setting(settings, "data_raw").glob("*/meta.json")):
        try:
            metas.append(json.loads(p.read_text()))
        except (OSError, json.JSONDecodeError):
            continue
    return metas


def _records(df: pd.DataFrame, limit: int | None = None) -> list[dict]:
    """DataFrame -> JSON-safe records (NaN -> null, numpy -> python)."""
    if df is None or df.empty:
        return []
    if limit:
        df = df.head(limit)
    return json.loads(df.to_json(orient="records", date_format="iso"))


def _clean(obj):
    """Recursively replace NaN/inf (not valid JSON) with None and numpy scalars with Python ones."""
    if isinstance(obj, dict):
        return {k: _clean(v) for k, v in obj.items()}
    if isinstance(obj, (list, tuple)):
        return [_clean(v) for v in obj]
    if hasattr(obj, "item") and not isinstance(obj, (str, bytes)):
        try:
            obj = obj.item()
        except (ValueError, TypeError):
            pass
    if isinstance(obj, float) and (math.isnan(obj) or math.isinf(obj)):
        return None
    return obj


def _labeled(settings: dict, meta: dict) -> pd.DataFrame:
    run_id = meta["run_id"]
    if run_id not in _label_cache:
        t = load_run_tables(settings, path_setting(settings, "data_raw") / run_id)
        # label_run needs the fields normalize derives (e.g. install_tabs, the tabs the extension
        # opened at install), exactly as `make analyze` passes them via runs.parquet.
        _label_cache[run_id] = label_run(meta_row(meta), t["netlog_requests"], t["cdp_requests"], t["mitm_flows"],
                                         t["phases"], t["activity"])
    return _label_cache[run_id]


def _extension_info(settings: dict, ext_id: str) -> dict:
    row = next((r for r in load_extensions(settings) if r["ext_id"] == ext_id), None)
    meta_path = path_setting(settings, "crx") / ext_id / "metadata.json"
    md = json.loads(meta_path.read_text()) if meta_path.exists() else {}
    return {
        "ext_id": ext_id,
        "name": md.get("name") or (row or {}).get("name") or ext_id,
        "version": md.get("version"),
        "manifest_version": md.get("manifest_version"),
        "category": (row or {}).get("category"),
        "permissions": md.get("permissions", []),
        "host_permissions": md.get("host_permissions", []),
        "content_script_matches": md.get("content_script_matches", []),
        "background_service_worker": md.get("background_service_worker"),
        "store_url": f"https://chromewebstore.google.com/detail/{ext_id}",
        "store": _store_info(settings, ext_id),
        "first_party": first_party_info(ext_id, settings),
    }


def _store_info(settings: dict, ext_id: str) -> dict | None:
    """CWS listing details (extensions/store.py); fetched on demand if missing."""
    p = path_setting(settings, "crx") / ext_id / "store.json"
    if not p.exists() and (path_setting(settings, "crx") / ext_id / "metadata.json").exists():
        try:
            from extensions.store import fetch_store_meta
            fetch_store_meta(ext_id, path_setting(settings, "crx"))
        except Exception:  # offline, or not a store extension
            return None
    if not p.exists():
        return None
    st = json.loads(p.read_text())
    keep = ("users", "rating", "rating_count", "developer", "developer_website", "privacy_policy", "updated",
            "data_handled", "declares_no_collection", "declarations", "privacy_disclosed")
    return {k: st.get(k) for k in keep}


def _received_chains(settings: dict, native_runs: list[dict], hosts: set[str]) -> pd.DataFrame:
    """Certificate chains and negotiated TLS that Chrome itself saw (NetLog, native runs)."""
    raw = path_setting(settings, "data_raw")
    parts = []
    for m in native_runs:
        socks = load_run_tables(settings, raw / m["run_id"])["netlog_sockets"]
        if len(socks) and "cert_chain" not in socks:  # parsed before chains were recorded
            socks = load_run_tables(settings, raw / m["run_id"], force=True)["netlog_sockets"]
        if len(socks):
            parts.append(socks[socks["host"].isin(hosts)])
    if not parts:
        return pd.DataFrame()
    socks = pd.concat(parts, ignore_index=True)
    cols = [c for c in ("host", "tls_version", "cipher_suite", "cert_chain") if c in socks]
    return socks[cols].drop_duplicates()


def _tls_security(settings: dict, ext: pd.DataFrame, complete: list[dict], scan: pd.DataFrame) -> dict:
    """Per-host TLS/CA grade combining the active scan with what Chrome received in native runs."""
    hosts: dict[str, dict] = {}
    if len(scan):
        for r in assess_scan(scan).to_dict("records"):
            hosts[r["host"] if r["port"] == 443 else f"{r['host']}:{r['port']}"] = {**r, "sources": ["scan"]}

    native = [m for m in complete if m.get("mode") == "native"]
    seen = _received_chains(settings, native, set(ext["fqdn"].dropna()))
    for host, g in (seen.groupby("host") if len(seen) else []):
        fs: list[dict] = []
        for r in g.to_dict("records"):
            fs += [f | {"source": "chrome"} for f in negotiated_findings(r.get("tls_version"), r.get("cipher_suite"))]
            fs += [f | {"source": "chrome"} for f in chain_findings(json.loads(r["cert_chain"]) if r.get("cert_chain") else [], verified=False)]
        fs = list({(f["severity"], f["detail"]): f for f in fs}.values())
        # NetLog sockets carry no port: file them under the scanned host:port when there is
        # exactly one such target and no :443 one (e.g. tls-v1-2.badssl.com:1012).
        if host not in hosts:
            ported = [k for k in hosts if k.startswith(f"{host}:")]
            if len(ported) == 1:
                host = ported[0]
        chain = json.loads(g["cert_chain"].dropna().iloc[0]) if "cert_chain" in g and g["cert_chain"].notna().any() else []
        row = hosts.setdefault(host, {
            "host": host, "port": 443, "grade": None, "findings": [], "sources": [],
            "ca": (chain[0].get("issuer_org") or chain[0].get("issuer_cn")) if chain else None,
            "root_ca": (chain[-1].get("issuer_org") or chain[-1].get("subject_org")) if chain else None,
            "chain": " > ".join(c.get("subject_cn") or "?" for c in chain) or None,
        })
        known = {(f["severity"], f["detail"]) for f in row["findings"]}
        row["findings"] = row["findings"] + [f for f in fs if (f["severity"], f["detail"]) not in known]
        row["sources"] = row["sources"] + ["chrome"]
        row["negotiated"] = ", ".join(sorted({f"{v} {c}" for v, c in zip(g["tls_version"].fillna("?"), g["cipher_suite"].fillna("?"))}))

    rows = []
    for row in hosts.values():
        fs = sorted(row["findings"], key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
        # A host whose scan failed is only graded if Chrome-side data exists for it.
        scanned_ok = row.get("grade") != "?" or "chrome" in row["sources"]
        rows.append(row | {
            "findings": fs,
            "grade": grade(fs) if scanned_ok else "?",
            "n_critical": sum(f["severity"] == "critical" for f in fs),
            "n_high": sum(f["severity"] == "high" for f in fs),
            "n_medium": sum(f["severity"] == "medium" for f in fs),
            "watchlist": ",".join(sorted({f["ca"] for f in fs if f.get("ca")})) or None,
        })
    rows.sort(key=lambda r: (-SEVERITY_RANK.get(max((f["severity"] for f in r["findings"]),
                                                    key=lambda s: SEVERITY_RANK.get(s, 0), default="info"), 0), r["host"]))
    graded = [r["grade"] for r in rows if r["grade"] != "?"]
    order = ["A", "A-", "B", "C", "F"]
    cas: dict[str, int] = {}
    for r in rows:
        if r.get("ca"):
            cas[r["ca"]] = cas.get(r["ca"], 0) + 1
    return {
        "overall_grade": max(graded, key=order.index) if graded else None,
        "grade_counts": {g: graded.count(g) for g in order if g in graded},
        "ca_hosts": [{"ca": k, "hosts": v} for k, v in sorted(cas.items(), key=lambda kv: -kv[1])],
        "watchlist_hits": sorted({w for r in rows if r["watchlist"] for w in r["watchlist"].split(",")}),
        "critical_hosts": [r["host"] for r in rows if r["n_critical"]],
        "hosts": rows,
    }


def analyze_extension(settings: dict, ext_id: str, category: str | None = None) -> dict:
    with _lock:
        return _analyze(settings, ext_id, category)


def _analyze(settings: dict, ext_id: str, category: str | None) -> dict:
    t0 = time.time()
    info = _extension_info(settings, ext_id)
    metas = all_run_metas(settings)
    ext_metas = [m for m in metas if m.get("ext_id") == ext_id]
    complete = [m for m in ext_metas if m.get("status") == "complete"]
    baselines = [m for m in metas if m.get("ext_id") == "baseline" and m.get("status") == "complete"]
    if category is None:
        category = info["category"] or next((m.get("category") for m in complete), None)
    info["category"] = category
    if complete and not info.get("name"):
        info["name"] = complete[0].get("ext_name")

    payload: dict = {
        **info,
        "analyzed_at": time.time(),
        "runs": [{
            "run_id": m["run_id"], "mode": m["mode"], "rep": m["rep"], "status": m.get("status"),
            "started": m.get("started"), "finished": m.get("finished"), "durations": m.get("durations"),
            "health_ok": (m.get("health") or {}).get("ok"), "health_reasons": (m.get("health") or {}).get("reasons"),
            "error": m.get("error"),
        } for m in ext_metas],
        "baselines_used": len(baselines),
    }
    if not complete:
        payload["status"] = "no_data"
        return _clean(payload)

    df = pd.concat([_labeled(settings, m) for m in complete + baselines], ignore_index=True)
    df = apply_diff(df, settings["crawl"].get("diff_min_runs", 2))
    df = add_trackers(df[df["ext_id"] == ext_id].copy())
    ext_all = df
    ext = add_party(ext_all[ext_all["label_final"].str.match(EXT_LABELS, na=False)].copy(), settings)

    raw = path_setting(settings, "data_raw")
    ws_parts = [load_run_tables(settings, raw / m["run_id"])["mitm_ws"].assign(run_id=m["run_id"]) for m in complete]
    ws = pd.concat([w for w in ws_parts if len(w)], ignore_index=True) if any(len(w) for w in ws_parts) else pd.DataFrame()
    leaks = find_leaks(ext, ws, raw)

    runs_df = pd.DataFrame([meta_row(m) for m in complete])
    per_mode = per_extension(ext, runs_df, leaks) if len(ext) else pd.DataFrame()
    starts = {m["run_id"]: m.get("started") or 0 for m in complete}

    # Labels for all traffic in the extension's runs (context for the attribution chart).
    labels = (ext_all.groupby(["mode", "label_final"]).size().rename("n").reset_index())
    label_runs = ext_all.groupby("mode")["run_id"].nunique()
    labels["per_run"] = labels["n"] / labels["mode"].map(label_runs)

    domains = domains_table(ext.assign(mode="all")) if len(ext) else pd.DataFrame()
    if len(domains):
        label_mix = ext.groupby("etld1")["label_final"].agg(lambda s: ",".join(f"{k}:{v}" for k, v in s.value_counts().items()))
        domains["labels"] = domains["etld1"].map(label_mix)
        domains["requests_per_run"] = domains["requests"] / len(complete)

    ext["t"] = ext["ts"] - ext["run_id"].map(starts)
    req_cols = ["run_id", "mode", "t", "phase", "page", "label_final", "party", "method", "url", "fqdn", "etld1", "scheme",
                "is_tracker", "tracker_lists", "org", "req_bytes", "resp_bytes", "status_mitm", "status",
                "initiator", "target_type", "resource_type", "layer_netlog", "layer_cdp", "layer_activity",
                "layer_diff"]
    reqs_out = ext[[c for c in req_cols if c in ext]].sort_values(["run_id", "t"])
    reqs_out = reqs_out.assign(url=reqs_out["url"].str.slice(0, 300))

    leaks_ext = pd.DataFrame()
    if len(leaks):
        lk = leaks[~leaks["via_referer"].fillna(False).astype(bool)
                   & ~leaks["same_site_as_page"].fillna(False).astype(bool)]
        if len(lk):
            leaks_ext = (lk.groupby(["dest_fqdn", "field", "value_encoding", "transport_encoding", "location",
                                     "scheme", "label_final"], dropna=False)
                         .agg(hits=("run_id", "size"), runs=("run_id", "nunique"), pages=("source_page", "nunique"),
                              example_url=("url", "first"), is_tracker=("is_tracker", "first"))
                         .reset_index().sort_values("hits", ascending=False))

    tls: dict = {"chrome_negotiated": [], "cert_issuers": [], "scan": []}
    nat = ext[(ext["mode"] == "native") & ext["is_tls"]]
    if len(nat) and "sec_protocol" in nat:
        tls["chrome_negotiated"] = _records(
            nat.groupby(["sec_protocol", "sec_cipher", "sec_key_exchange", "sec_issuer"], dropna=False)
            .agg(requests=("url", "size"), hosts=("fqdn", "nunique")).reset_index()
            .sort_values("requests", ascending=False))
    if "mitm_cert_issuer_org" in ext:
        iss = ext.dropna(subset=["mitm_cert_issuer_org"]).groupby("mitm_cert_issuer_org")["fqdn"].nunique()
        tls["cert_issuers"] = [{"issuer": k, "hosts": int(v)} for k, v in iss.sort_values(ascending=False).items()]
    scan_path = path_setting(settings, "data_processed") / "tls_scan.parquet"
    scan = pd.DataFrame()
    if scan_path.exists():
        scan = pd.read_parquet(scan_path)
        scan = scan[scan["host"].isin(set(ext["fqdn"].dropna()))]
        keep = ["host", "port", "scan_status", "supports_tls_1_0", "supports_tls_1_1", "supports_tls_1_2",
                "supports_tls_1_3", "cert_issuer_org", "cert_issuer_cn", "cert_key_type", "cert_key_bits",
                "cert_lifetime_days", "cert_not_after", "hsts_max_age"]
        tls["scan"] = _records(scan[[c for c in keep if c in scan]])
    tls["security"] = _tls_security(settings, ext, complete, scan)

    api_calls: list[dict] = []
    injections = 0
    acts = [load_run_tables(settings, raw / m["run_id"])["activity"] for m in complete]
    acts = [a for a in acts if len(a)]
    if acts:
        a = pd.concat(acts, ignore_index=True)
        a = a[a["ext_id_activity"] == ext_id]
        injections = int((a["action"] == "content_script").sum())
        calls = a[a["action"].isin(["api_call", "api_event"])].groupby(["action", "api_name"]).size()
        api_calls = [{"action": k[0], "api": k[1], "count": int(v)} for k, v in calls.sort_values(ascending=False).head(40).items()]

    phases = []
    for m in complete:
        t = load_run_tables(settings, raw / m["run_id"])["phases"]
        for r in t.to_dict("records"):
            if r["phase"] != "startup":
                phases.append({"run_id": m["run_id"], "t": r["start"] - (m.get("started") or 0),
                               "phase": r["phase"], "page": r.get("page")})

    proxy = {"proxy_changed": False, "proxy_bypass_requests": 0, "proxy_targets": [], "proxy_configs": []}
    for m in complete:
        ps = proxy_summary(load_run_tables(settings, raw / m["run_id"]).get("netlog_proxy"), m["mode"], settings)
        proxy["proxy_changed"] |= ps["proxy_changed"]
        proxy["proxy_bypass_requests"] += ps["proxy_bypass_requests"]
        proxy["proxy_targets"] = sorted(set(proxy["proxy_targets"]) | set(ps["proxy_targets"]))
        proxy["proxy_configs"] = sorted(set(proxy["proxy_configs"]) | set(ps["proxy_configs"]))

    n = len(complete)
    summary = {
        "runs": n,
        "requests_per_run": len(ext) / n,
        "browser_log_attributed_per_run": int(ext["label_final"].str.startswith("ext-").sum()) / n,
        "diff_only_per_run": int((ext["label_final"] == "diff-only").sum()) / n,
        "unique_fqdn": int(ext["fqdn"].nunique()),
        "unique_etld1": int(ext["etld1"].nunique()),
        "unique_orgs": int(ext["org"].nunique()),
        "pct_plaintext": float(100 * (1 - ext["is_tls"].mean())) if len(ext) else 0.0,
        "plaintext_hosts": sorted(ext.loc[~ext["is_tls"].astype(bool), "fqdn"].dropna().unique().tolist()),
        "pct_tracker_requests": float(100 * ext["is_tracker"].fillna(False).astype(bool).mean()) if len(ext) else 0.0,
        "tracker_etld1s": sorted(ext.loc[ext["is_tracker"].fillna(False).astype(bool), "etld1"].dropna().unique().tolist()),
        "req_bytes": float(ext["req_bytes"].sum()) if "req_bytes" in ext else None,
        "resp_bytes": float(ext["resp_bytes"].sum()) if "resp_bytes" in ext else None,
        "leak_hits": int(leaks_ext["hits"].sum()) if len(leaks_ext) else 0,
        "leak_fields": sorted(leaks_ext["field"].unique().tolist()) if len(leaks_ext) else [],
        "content_script_injections": injections,
        "all_healthy": all((m.get("health") or {}).get("ok", True) for m in complete),
        "tls_grade": tls["security"]["overall_grade"],
        "tls_critical_hosts": tls["security"]["critical_hosts"],
        "ca_watchlist": tls["security"]["watchlist_hits"],
        "pct_first_party": float(100 * (ext["party"] == "first").mean()) if len(ext) else 0.0,
        "third_party_etld1s": sorted(ext.loc[ext["party"] == "third", "etld1"].dropna().unique().tolist()),
        **proxy,
    }
    store = info.get("store") or {}
    # Same rule as metrics.py: declares no collection, yet seeded data reached a destination
    # other than the test pages' own services.
    leak_dests = leaks_ext["dest_fqdn"].dropna().tolist() if len(leaks_ext) else []
    summary["disclosure_mismatch"] = bool(store.get("declares_no_collection")) and strict_leak(leak_dests)
    idle = ext[ext["phase"].isin(IDLE_PHASES) & ext["is_tracker"].fillna(False).astype(bool)]
    summary["idle_trackers"] = sorted(idle["etld1"].dropna().unique().tolist())

    payload.update({
        "status": "ok",
        "summary": summary,
        "per_mode": _records(per_mode),
        "labels": _records(labels),
        "domains": _records(domains),
        "requests": _records(reqs_out, limit=1500),
        "requests_total": len(reqs_out),
        "phases": phases,
        "leaks": _records(leaks_ext),
        "tls": tls,
        "api_calls": api_calls,
        "analysis_seconds": round(time.time() - t0, 2),
    })
    payload = _clean(payload)
    (results_dir(settings) / f"{ext_id}.json").write_text(json.dumps(payload, allow_nan=False))
    return payload


def list_results(settings: dict) -> list[dict]:
    """Short summaries of every saved dashboard result."""
    out = []
    for p in sorted(results_dir(settings).glob("*.json")):
        try:
            r = json.loads(p.read_text())
        except (OSError, json.JSONDecodeError):
            continue
        out.append({k: r.get(k) for k in ("ext_id", "name", "version", "category", "status", "analyzed_at")}
                   | {"summary": {k: (r.get("summary") or {}).get(k) for k in
                                  ("runs", "requests_per_run", "unique_etld1", "pct_plaintext",
                                   "pct_tracker_requests", "leak_hits", "all_healthy", "tls_grade",
                                   "ca_watchlist", "proxy_changed")}})
    return out
