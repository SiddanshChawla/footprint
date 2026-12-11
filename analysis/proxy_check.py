"""Did an extension change Chrome's proxy (VPN/proxy extensions)?

The crawler sets Chrome's proxy to mitmproxy (mitm mode) or none (native
mode). An extension using chrome.proxy can replace that, which sends its
traffic, and possibly all browsing, around mitmproxy: content then can't be
searched for leaks, though NetLog still records the requests. NetLog logs
every proxy config change and the proxy each request resolved to; this
module compares them to what the crawler configured.

Usage: proxy_summary(netlog_proxy_df, mode, settings) -> dict
"""
from __future__ import annotations

import json

import pandas as pd

OURS_DIRECT = {"DIRECT", "direct://", "None", ""}


def _ours(settings: dict) -> str:
    return f"{settings['proxy']['host']}:{settings['proxy']['port']}"


def _is_expected_config(value: str, mode: str, ours: str) -> bool:
    """mitm: a fixed proxy pointing at mitmproxy. native: no fixed proxy or PAC script
    (direct / system / auto-detect)."""
    text = value or ""
    sets_proxy = any(k in text for k in ("single_proxy", "proxy_per_scheme", "pac_url", "pac_script"))
    if mode == "mitm":
        return f"[{ours}]" in text and "pac_" not in text and "proxy_per_scheme" not in text
    return not sets_proxy


def _is_expected_resolution(value: str, mode: str, ours: str) -> bool:
    v = (value or "").strip()
    return v == f"PROXY {ours}" if mode == "mitm" else v in OURS_DIRECT


def proxy_summary(proxy: pd.DataFrame, mode: str, settings: dict) -> dict:
    """Per-run verdict: other proxy configs seen, and requests that resolved elsewhere."""
    out = {"proxy_changed": False, "proxy_configs": [], "proxy_bypass_requests": 0, "proxy_targets": []}
    if proxy is None or proxy.empty:
        return out
    ours = _ours(settings)
    cfg = proxy[proxy["kind"] == "config"]
    foreign = sorted({v for v in cfg["value"].dropna() if not _is_expected_config(v, mode, ours)})
    res = proxy[proxy["kind"] == "resolved"]
    other = res[[not _is_expected_resolution(v, mode, ours) for v in res["value"]]]
    out["proxy_changed"] = bool(foreign) or len(other) > 0
    out["proxy_configs"] = foreign
    out["proxy_bypass_requests"] = int(other["n"].sum()) if len(other) else 0
    out["proxy_targets"] = sorted(other["value"].unique().tolist()) if len(other) else []
    return out


def runs_proxy_table(proxy_all: pd.DataFrame, runs: pd.DataFrame, settings: dict) -> pd.DataFrame:
    """proxy_summary for every run in runs.parquet (needs run_id + mode)."""
    rows = []
    for r in runs[["run_id", "ext_id", "mode"]].to_dict("records"):
        p = proxy_all[proxy_all["run_id"] == r["run_id"]] if len(proxy_all) else pd.DataFrame()
        s = proxy_summary(p, r["mode"], settings)
        rows.append({**r, **{k: (json.dumps(v) if isinstance(v, list) else v) for k, v in s.items()}})
    return pd.DataFrame(rows)
