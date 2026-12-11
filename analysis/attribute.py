"""Merge the three layers into one labeled per-request table: requests.parquet.

Base rows are NetLog requests that went to the network (http/https/ws/wss).
CDP and mitmproxy records are joined on (url, method, nearest timestamp).
mitmproxy flows with no NetLog match are appended as extra rows.

Labels (see PLAN.md section 4):
  ext-background      NetLog initiator or CDP target is chrome-extension://<run ext>
  ext-content-script  CDP initiator stack has the run's extension; Fetch/XHR-like type
                      (not when the stack's outermost caller is web-page code: see ext_hooked)
  ext-injected        CDP initiator stack has the run's extension with a non-fetch type,
                      or the extension activity log recorded a content-script-triggered
                      load of this URL (blinkRequestResource). Chrome reports DOM-inserted
                      <img>/<script> loads as parser-initiated, so the activity log is the
                      main signal here.
  page                web page traffic (CDP page/frame/worker target, or web initiator)
  browser             Chrome itself (no initiator, no page target) or a built-in extension
  opened-tab          web traffic from a tab the extension opened at install (onboarding /
                      welcome page) and the iframes inside it: caused by the extension, but
                      it is a website's traffic, so it is kept out of ext-* / diff-only and
                      reported separately (metrics: opened_tab_*)
  unmatched           seen by mitmproxy only (no NetLog match)
  label_final         = label for ext-* and opened-tab; otherwise "diff-only" when an extension
                        run contacts a host pattern that (a) never appears in any baseline run
                        and (b) recurs in at least crawl.diff_min_runs of that extension's runs.
                        Chrome's extension-store/update services (CHROME_SERVICE_HOSTS) are
                        always "browser": baselines have no extension, so they never contact them.

ext_hooked (bool): a page request whose call stack passes through the run's extension
  but starts in web-page code, i.e. the extension wrapped the page's fetch/XHR (e.g. WOT's
  XMLHttpRequest.prototype.send hook seeing BBC's analytics beacons). The extension can read
  these, but the page sent them, so they stay "page" and are counted separately
  (metrics: hooked_requests).

Per-layer columns layer_netlog / layer_cdp / layer_activity / layer_diff (bool:
"this layer alone says the run's extension caused it") feed validate_groundtruth.py.

Usage: .venv/bin/python -m analysis.attribute
"""
from __future__ import annotations

import re
from urllib.parse import unquote

import pandas as pd

from analysis.domains import etld1, host_of
from analysis.loaders import ext_id_of
from analysis.trackers import TrackerMatcher
from common.config import load_settings, path_setting

FETCH_TYPES = {"Fetch", "XHR", "WebSocket", "EventSource", "Ping", "Preflight"}
NET_SCHEMES = ("http://", "https://", "ws://", "wss://")
HEX_LABEL = re.compile(r"[0-9a-f]{12,}")
# Chrome's own requests about installed extensions (store metadata, update checks, CRX
# downloads). Only extension runs make them, so the baseline diff would wrongly blame the
# extension. Matched as the host or any subdomain of it.
CHROME_SERVICE_HOSTS = ("chromewebstore.googleapis.com", "clients2.google.com",
                        "clients2.googleusercontent.com", "update.googleapis.com", "gvt1.com")


def is_chrome_service(fqdn: pd.Series) -> pd.Series:
    f = fqdn.fillna("")
    return f.isin(CHROME_SERVICE_HOSTS) | f.str.endswith(tuple("." + h for h in CHROME_SERVICE_HOSTS))


def _random_label(label: str) -> bool:
    """Per-request/per-session subdomain labels, e.g. ad safeframes
    (<32 hex>.safeframe.googlesyndication.com) or video edges (rr4---sn-ab12cd.googlevideo.com)."""
    if HEX_LABEL.fullmatch(label) or "---" in label:
        return True
    digits = sum(c.isdigit() for c in label)
    return len(label) >= 16 and label.isalnum() and digits / len(label) >= 0.25


def host_pattern(fqdn) -> str | None:
    """Hostname with random-looking leading labels replaced by '*', so that
    baseline matching isn't defeated by per-request subdomains."""
    if not isinstance(fqdn, str):
        return None
    reg = etld1(fqdn) or fqdn
    sub = fqdn[: -len(reg)].rstrip(".") if fqdn.endswith(reg) and fqdn != reg else ""
    if not sub:
        return fqdn
    labels = ["*" if _random_label(lbl) else lbl for lbl in sub.split(".")]
    return ".".join(labels + [reg])


def url_key(url) -> str | None:
    """Join key: percent-decoded URL without fragment (NetLog, CDP, and
    mitmproxy escape characters like | differently)."""
    if not isinstance(url, str):
        return None
    return unquote(url.split("#", 1)[0])


def _match_join(left: pd.DataFrame, right: pd.DataFrame, tol: float, suffix: str) -> tuple[pd.DataFrame, set]:
    """One-to-one join on (url_key, method): within each key, rows are paired
    in time order with the first unused right row within ±tol seconds.
    Returns (left with right's columns added, set of matched right indices)."""
    right = right.dropna(subset=["url", "method", "ts"])
    if right.empty or left.empty:
        return left, set()
    lk = pd.Series([url_key(u) for u in left["url"]], index=left.index)
    rk = pd.Series([url_key(u) for u in right["url"]], index=right.index)
    left_groups = left.groupby([lk, left["method"]]).groups
    pairs: dict = {}
    for key, ridx in right.groupby([rk, right["method"]]).groups.items():
        lidx = left_groups.get(key)
        if lidx is None:
            continue
        rts = right.loc[ridx, "ts"].sort_values()
        r_items = list(zip(rts.index, rts.values))
        used: set = set()
        j = 0
        for li, lt in left.loc[lidx, "ts"].sort_values().items():
            while j < len(r_items) and r_items[j][1] < lt - tol:
                j += 1
            k = j
            while k < len(r_items) and r_items[k][1] <= lt + tol:
                if r_items[k][0] not in used:
                    used.add(r_items[k][0])
                    pairs[li] = r_items[k][0]
                    break
                k += 1
    matched = right.loc[list(pairs.values())].drop(columns=["url", "method"])
    matched = matched.rename(columns={"ts": f"ts{suffix}"})
    matched.index = list(pairs.keys())
    clash = [c for c in matched.columns if c in left.columns]
    matched = matched.rename(columns={c: f"{c}{suffix}" for c in clash})
    return left.join(matched, how="left"), set(pairs.values())


def _phase_for(ts: pd.Series, phases: pd.DataFrame) -> pd.DataFrame:
    p = phases.sort_values("start").reset_index(drop=True)
    df = pd.DataFrame({"ts": ts.values, "_i": range(len(ts))}).sort_values("ts")
    m = pd.merge_asof(df, p, left_on="ts", right_on="start", direction="backward")
    return m.sort_values("_i")[["phase", "page_idx", "page"]].reset_index(drop=True)


def label_run(run: dict, nl: pd.DataFrame, cdp: pd.DataFrame, mitm: pd.DataFrame,
              phases: pd.DataFrame, activity: pd.DataFrame) -> pd.DataFrame:
    run_ext = None if run["ext_id"] == "baseline" else run["ext_id"]

    base = nl[nl["sent_to_network"] & nl["url"].str.startswith(NET_SCHEMES, na=False)].copy() if len(nl) else pd.DataFrame()
    if base.empty:
        base = pd.DataFrame(columns=["ts", "url", "method", "initiator"])
    base["source"] = "netlog"

    cdp_cols = ["ts", "url", "method", "resource_type", "target_type", "target_url", "target_ext",
                "initiator_type", "initiator_url", "stack_ext_ids", "stack_top_url", "stack_root_url", "document_url",
                "status", "sec_protocol", "sec_cipher", "sec_key_exchange", "sec_issuer", "sec_subject",
                "encoded_bytes", "post_data", "tab_id"]
    base = base.reset_index(drop=True)
    if len(cdp):
        c = cdp[cdp["url"].str.startswith(NET_SCHEMES, na=False)][[x for x in cdp_cols if x in cdp]]
        base, _ = _match_join(base, c.reset_index(drop=True), tol=3.0, suffix="_cdp")

    if len(mitm):
        m = (mitm.dropna(subset=["url"])  # drops tls_failed rows
             .drop(columns=["host"])
             .rename(columns={"status": "status_mitm", "error": "error_mitm", "scheme": "scheme_mitm"})
             .reset_index(drop=True))
        base, matched = _match_join(base, m, tol=5.0, suffix="_mitm")
        extra = m.drop(index=list(matched))
        if len(extra):
            # Seen by the proxy but not matched to a NetLog request.
            extra = extra.assign(source="mitm-only")
            base = pd.concat([base, extra], ignore_index=True)

    # Activity log: content-script-triggered resource loads of the run's extension.
    if run_ext and len(activity) and "res_url" in activity:
        act = activity[(activity["ext_id_activity"] == run_ext) & activity["res_url"].notna()]
        act = pd.DataFrame({"url": act["res_url"], "method": "GET", "ts": act["ts"],
                            "activity_res_type": act["res_type"]}).reset_index(drop=True)
        base, _ = _match_join(base, act, tol=5.0, suffix="_act")
    if "ts_act" not in base:
        base["ts_act"] = None

    for col in ("initiator", "target_ext", "stack_ext_ids", "stack_root_url", "resource_type", "target_type",
                "target_url", "request_type", "tab_id"):
        if col not in base:
            base[col] = None

    nl_ext = base["initiator"].map(ext_id_of)
    tgt_ext = base["target_ext"]
    stack_has_run_ext = base["stack_ext_ids"].fillna("").str.contains(run_ext) if run_ext else pd.Series(False, index=base.index)
    # Extension frames on top of a stack that starts in page code = a fetch/XHR wrapper.
    hooked = stack_has_run_ext & base["stack_root_url"].fillna("").str.startswith(("http://", "https://"))
    stack_has_run_ext = stack_has_run_ext & ~hooked
    web_initiator = base["initiator"].fillna("").str.startswith(("http://", "https://"))
    page_target = base["target_type"].isin(["page", "iframe", "worker", "shared_worker"]) & \
        base["target_url"].fillna("").str.startswith(("http://", "https://", "about:"))
    page_sw = (base["target_type"] == "service_worker") & ~base["target_url"].fillna("").str.startswith("chrome-extension://")
    # Top-level/iframe navigations (incl. the crawler's own driver.get) carry no initiator.
    frame_nav = base["request_type"].isin(["main frame", "sub frame"])

    act_hit = base["ts_act"].notna()

    direct_ext = nl_ext.fillna(tgt_ext)
    labels = []
    for i in base.index:
        de = direct_ext[i]
        if isinstance(de, str):
            labels.append("ext-background" if de == run_ext else "browser")
        elif stack_has_run_ext[i]:
            labels.append("ext-content-script" if base.at[i, "resource_type"] in FETCH_TYPES else "ext-injected")
        elif act_hit[i]:
            labels.append("ext-injected")
        elif page_target[i] or page_sw[i] or web_initiator[i] or frame_nav[i]:
            labels.append("page")
        elif base.at[i, "source"] == "mitm-only":
            labels.append("unmatched")  # proxy saw it, browser logs didn't
        else:
            labels.append("browser")
    base["label"] = labels
    base["direct_ext_id"] = direct_ext
    base["ext_hooked"] = hooked & base["label"].isin(["page", "unmatched"])

    base["layer_netlog"] = (nl_ext == run_ext) if run_ext else False
    base["layer_cdp"] = ((tgt_ext == run_ext) | stack_has_run_ext) if run_ext else False
    base["layer_activity"] = act_hit if run_ext else False

    base["fqdn"] = base["url"].map(host_of)
    # Web traffic inside a tab the extension opened at install (not the crawler's tab).
    install_tabs = set(str(run.get("install_tabs") or "").split(",")) - {""}
    if run_ext and install_tabs:
        in_tab = base["tab_id"].isin(install_tabs) & ~base["label"].str.startswith("ext-")
        base.loc[in_tab, "label"] = "opened-tab"
    base.loc[is_chrome_service(base["fqdn"]) & ~base["label"].str.startswith("ext-"), "label"] = "browser"
    base["etld1"] = base["fqdn"].map(etld1)
    base["scheme"] = base["url"].str.extract(r"^(\w+)://", expand=False)
    base["is_tls"] = base["scheme"].isin(["https", "wss"])
    for col in ("run_id", "ext_id", "category", "mode", "rep"):
        base[col] = run[col]
    ph = _phase_for(base["ts"], phases) if len(phases) and len(base) else None
    if ph is not None:
        base[["phase", "page_idx", "page"]] = ph.values
    return base


def apply_diff(df: pd.DataFrame, min_runs: int = 2) -> pd.DataFrame:
    """Layer 3: baseline diff on host patterns. Two filters against real-site drift:
      1. a pattern seen in ANY baseline run (either mode) is never extension-induced;
      2. it must recur in >= min_runs of the extension's runs (any mode),
         capped at how many runs that extension has.
    `df` must contain the extension runs and the baseline runs to compare against."""
    df = df.copy()
    df["host_pattern"] = df["fqdn"].map(host_pattern)
    is_ext_run = df["ext_id"] != "baseline"
    baseline_patterns = set(df.loc[~is_ext_run, "host_pattern"].dropna())
    df["in_baseline"] = df["host_pattern"].isin(baseline_patterns)
    runs_per_ext = df[is_ext_run].groupby("ext_id")["run_id"].nunique()
    df["diff_runs"] = df.groupby(["ext_id", "host_pattern"])["run_id"].transform("nunique")
    needed = df["ext_id"].map(runs_per_ext).clip(upper=min_runs).fillna(1)
    df["layer_diff"] = (is_ext_run & ~df["in_baseline"] & (df["diff_runs"] >= needed)
                        & ~is_chrome_service(df["fqdn"]))
    keep = df["label"].str.startswith("ext-") | (df["label"] == "opened-tab")
    df["label_final"] = df["label"].where(keep | ~df["layer_diff"], "diff-only")
    return df


_MATCHER: TrackerMatcher | None = None


def add_trackers(df: pd.DataFrame) -> pd.DataFrame:
    """Join tracker-list matches and owning organization per hostname."""
    global _MATCHER
    if _MATCHER is None:
        _MATCHER = TrackerMatcher()
    hosts = pd.DataFrame({"fqdn": df["fqdn"].dropna().unique()})
    hosts = pd.concat([hosts, pd.DataFrame([_MATCHER.match(h) for h in hosts["fqdn"]])], axis=1)
    return df.merge(hosts, on="fqdn", how="left")


def main() -> None:
    settings = load_settings()
    proc = path_setting(settings, "data_processed")
    runs = pd.read_parquet(proc / "runs.parquet")
    names = ("netlog_requests", "cdp_requests", "mitm_flows", "phases", "activity")
    tables = {n: pd.read_parquet(proc / f"{n}.parquet") if (proc / f"{n}.parquet").exists() else pd.DataFrame()
              for n in names}

    def for_run(name, run_id):
        df = tables[name]
        return df[df["run_id"] == run_id].drop(columns=["run_id"]) if len(df) else pd.DataFrame()

    parts = []
    for run in runs.to_dict("records"):
        parts.append(label_run(run, *(for_run(n, run["run_id"]) for n in names)))
    df = pd.concat(parts, ignore_index=True)

    df = apply_diff(df, settings["crawl"].get("diff_min_runs", 2))
    if not df["in_baseline"].any():
        print("warning: no baseline runs; every non-extension-labeled host counts as diff-only")
    df = add_trackers(df)

    df.to_parquet(proc / "requests.parquet", index=False)
    print(f"requests.parquet: {len(df)} rows")
    summary = df[df["ext_id"] != "baseline"].groupby(["ext_id", "mode", "label_final"]).size().unstack(fill_value=0)
    print(summary.to_string())


if __name__ == "__main__":
    main()
