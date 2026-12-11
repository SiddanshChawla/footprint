"""Compute per-extension / per-category metrics from the labeled tables.

Writes CSVs to data/processed/metrics/:
  per_extension.csv     footprint, plaintext share, trackers, bytes, phases, leaks, first/third party,
                        proxy override, CWS users/rating/privacy disclosure, disclosure mismatch
  per_category.csv      the same, aggregated by category
  domains.csv           per (extension, eTLD+1): volume, timing, periodicity, tracker/org, party
  top_domains.csv       eTLD+1s ranked by how many extensions contact them
  category_overlap.csv  Jaccard similarity of contacted eTLD+1 sets between categories
  tls_observed.csv      Chrome-negotiated TLS version/cipher/issuer (native runs, CDP)
  tls_scan_summary.csv  version support, CA distribution, grades, and CA watchlist hits
  tls_security.csv      per-host TLS/CA grade + findings, with the extensions contacting it

By default "extension traffic" = label_final in ext-* or diff-only.
--strict uses only browser-log attributions (ext-*).

per_extension.csv also has:
  unique_etld1_new / unique_fqdn_new   destinations never contacted in any baseline run, i.e.
      excluding re-fetches of the visited pages' own hosts (e.g. Dark Reader re-downloading a
      site's CSS/fonts). This is the headline footprint number.
  hooked_requests / hooked_etld1s   page requests that passed through the extension's
      wrapper of fetch/XHR (attribute.py ext_hooked): the extension could read them.
  Extensions with no attributed traffic are listed with zeros.
  opened_tab_*   traffic of tabs the extension opened at install (label opened-tab), reported
      separately from the extension's own traffic.

Usage: .venv/bin/python -m analysis.metrics [--strict] [--mode mitm]
"""
from __future__ import annotations

import argparse
import itertools

import pandas as pd

from analysis.first_party import add_party
from analysis.leaks import IDLE_PHASES, strict_leak
from analysis.proxy_check import runs_proxy_table
from analysis.tls_security import assess_scan
from extensions.store import CSV_PATH as STORE_CSV
from common.config import load_settings, path_setting


def ext_traffic(reqs: pd.DataFrame, strict: bool) -> pd.DataFrame:
    pattern = r"ext-" if strict else r"ext-|diff-only"
    df = reqs[(reqs["ext_id"] != "baseline") & reqs["label_final"].str.match(pattern, na=False)]
    return df[~df["category"].isin(["groundtruth", "tlstest"])]


def per_extension(df: pd.DataFrame, runs: pd.DataFrame, leaks: pd.DataFrame) -> pd.DataFrame:
    n_runs = runs[runs["ext_id"] != "baseline"].groupby(["ext_id", "mode"]).size().rename("n_runs")
    names = dict(zip(runs["ext_id"], runs["ext_name"]))
    d = df.assign(
        is_tracker=df["is_tracker"].fillna(False).astype(bool),
        is_tls=df["is_tls"].astype(bool),
        plaintext_fqdn=df["fqdn"].where(~df["is_tls"].astype(bool)),
        tracker_etld1=df["etld1"].where(df["is_tracker"].fillna(False).astype(bool)),
        attributed=df["label_final"].str.startswith("ext-"),
        diff_only=df["label_final"] == "diff-only",
        req_bytes=df.get("req_bytes", pd.Series(0, index=df.index)),
        resp_bytes=df.get("resp_bytes", pd.Series(0, index=df.index)),
        new_fqdn=df["fqdn"].where(~df["in_baseline"].astype(bool)),
        new_etld1=df["etld1"].where(~df["in_baseline"].astype(bool)),
    )
    out = d.groupby(["ext_id", "mode"]).agg(
        category=("category", "first"),
        requests=("url", "size"),
        unique_fqdn=("fqdn", "nunique"),
        unique_etld1=("etld1", "nunique"),
        unique_fqdn_new=("new_fqdn", "nunique"),
        unique_etld1_new=("new_etld1", "nunique"),
        unique_orgs=("org", "nunique"),
        pct_plaintext=("is_tls", lambda s: 100 * (1 - s.mean())),
        plaintext_hosts=("plaintext_fqdn", lambda s: ",".join(sorted(s.dropna().unique())) or None),
        pct_tracker_requests=("is_tracker", lambda s: 100 * s.mean()),
        tracker_etld1s=("tracker_etld1", "nunique"),
        req_bytes=("req_bytes", "sum"),
        resp_bytes=("resp_bytes", "sum"),
        browser_log_attributed=("attributed", "sum"),
        diff_only=("diff_only", "sum"),
    )
    # Keep extensions with no attributed traffic (zeros), not just those that sent something.
    study = n_runs[n_runs.index.get_level_values("ext_id").isin(
        runs.loc[~runs["category"].isin(["groundtruth", "tlstest"]), "ext_id"])].index
    out = out.reindex(out.index.union(study))
    zero_cols = [c for c in out.columns if c not in ("category", "plaintext_hosts", "pct_plaintext",
                                                         "pct_tracker_requests")]
    out[zero_cols] = out[zero_cols].fillna(0)
    out["category"] = out["category"].fillna(pd.Series(
        [dict(zip(runs["ext_id"], runs["category"])).get(e) for e, _ in out.index], index=out.index))
    out.insert(0, "name", [names.get(e) for e, _ in out.index])
    for phase in ("startup", "install_idle", "browse", "post_idle"):
        out[f"req_{phase}"] = df[df["phase"] == phase].groupby(["ext_id", "mode"]).size()
    out = out.join(n_runs, how="left")
    if "party" in df:
        g = df.groupby(["ext_id", "mode"])
        out["pct_first_party"] = g["party"].apply(lambda s: 100 * (s == "first").mean())
        out["third_party_etld1s"] = df[df["party"] == "third"].groupby(["ext_id", "mode"])["etld1"].nunique()
        out["third_party_etld1s"] = out["third_party_etld1s"].fillna(0).astype(int)
    per_run_cols = ["requests", "req_bytes", "resp_bytes"] + [c for c in out if c.startswith("req_")]
    for c in dict.fromkeys(per_run_cols):
        if c in out:
            out[f"{c}_per_run"] = out[c] / out["n_runs"]
    out["browse_requests_per_page"] = out["req_browse_per_run"] / 10 if "req_browse_per_run" in out else None

    if len(leaks):
        lk = leaks[leaks["label_final"].str.match(r"ext-|diff-only", na=False) & ~leaks["via_referer"]]
        lg = lk.groupby(["ext_id", "mode"])
        out["leak_hits"] = lg.size()
        out["leak_fields"] = lg["field"].apply(lambda s: ",".join(sorted(s.unique())))
        out["leak_dest_hosts"] = lg["dest_fqdn"].apply(lambda s: ",".join(sorted(s.dropna().unique())))
        out["leak_over_http"] = lg["scheme"].apply(lambda s: (s == "http").sum())
    return out.reset_index()


def opened_tabs(reqs: pd.DataFrame) -> pd.DataFrame:
    """Per (extension, mode): traffic of tabs the extension opened at install."""
    t = reqs[reqs["label_final"] == "opened-tab"]
    t = t.assign(tracker_etld1=t["etld1"].where(t["is_tracker"].fillna(False).astype(bool)))
    return t.groupby(["ext_id", "mode"]).agg(
        opened_tab_requests=("url", "size"),
        opened_tab_etld1s=("etld1", "nunique"),
        opened_tab_tracker_etld1s=("tracker_etld1", "nunique"),
        opened_tab_trackers=("tracker_etld1", lambda s: ",".join(sorted(s.dropna().unique())) or None),
    )


def hooked(reqs: pd.DataFrame) -> pd.DataFrame:
    """Per (extension, mode): page requests that went through the extension's fetch/XHR hook."""
    if "ext_hooked" not in reqs:
        return pd.DataFrame(columns=["hooked_requests", "hooked_etld1s"])
    t = reqs[reqs["ext_hooked"].fillna(False).astype(bool)]
    return t.groupby(["ext_id", "mode"]).agg(hooked_requests=("url", "size"),
                                             hooked_etld1s=("etld1", "nunique"))


def per_category(per_ext: pd.DataFrame) -> pd.DataFrame:
    num = per_ext.select_dtypes("number").columns
    g = per_ext.groupby(["category", "mode"])
    out = g[list(num)].median().add_prefix("median_")
    out.insert(0, "n_extensions", g.size())
    return out.reset_index()


def domains_table(df: pd.DataFrame) -> pd.DataFrame:
    def timing(x: pd.DataFrame) -> pd.Series:
        gaps = x.sort_values("ts").groupby("run_id")["ts"].diff().dropna()
        return pd.Series({
            "requests": len(x),
            "runs_seen": x["run_id"].nunique(),
            "req_bytes": x["req_bytes"].sum() if "req_bytes" in x else None,
            "resp_bytes": x["resp_bytes"].sum() if "resp_bytes" in x else None,
            "fqdns": ",".join(sorted(x["fqdn"].dropna().unique())[:10]),
            "pct_plaintext": 100 * (1 - x["is_tls"].mean()),
            "phases": ",".join(sorted(x["phase"].dropna().unique())),
            "median_gap_s": gaps.median() if len(gaps) else None,
            # Low coefficient of variation of inter-arrival gaps suggests a timer-driven beacon.
            "gap_cv": (gaps.std() / gaps.mean()) if len(gaps) > 2 and gaps.mean() > 0 else None,
            "is_tracker": bool(x["is_tracker"].any()),
            "tracker_lists": x["tracker_lists"].dropna().iloc[0] if x["tracker_lists"].notna().any() else None,
            "org": x["org"].dropna().iloc[0] if x["org"].notna().any() else None,
            "party": x["party"].iloc[0] if "party" in x else None,
        })

    rows = []
    for (ext, cat, mode, dom), x in df.groupby(["ext_id", "category", "mode", "etld1"]):
        rows.append({"ext_id": ext, "category": cat, "mode": mode, "etld1": dom, **timing(x)})
    return pd.DataFrame(rows).sort_values(["ext_id", "requests"], ascending=[True, False])


def top_domains(df: pd.DataFrame) -> pd.DataFrame:
    g = df.groupby("etld1")
    return pd.DataFrame({
        "n_extensions": g["ext_id"].nunique(),
        "n_categories": g["category"].nunique(),
        "categories": g["category"].apply(lambda s: ",".join(sorted(s.unique()))),
        "requests": g.size(),
        "is_tracker": g["is_tracker"].any(),
        "org": g["org"].first(),
    }).sort_values(["n_extensions", "requests"], ascending=False).reset_index()


def category_overlap(df: pd.DataFrame) -> pd.DataFrame:
    sets = df.groupby("category")["etld1"].apply(lambda s: set(s.dropna()))
    rows = []
    for a, b in itertools.combinations_with_replacement(sets.index, 2):
        inter, union = len(sets[a] & sets[b]), len(sets[a] | sets[b])
        rows.append({"cat_a": a, "cat_b": b, "shared": inter, "jaccard": inter / union if union else None})
    return pd.DataFrame(rows)


def tls_observed(df: pd.DataFrame) -> pd.DataFrame:
    nat = df[(df["mode"] == "native") & df["is_tls"]]
    if nat.empty or "sec_protocol" not in nat:
        return pd.DataFrame()
    return (nat.groupby(["category", "sec_protocol", "sec_cipher", "sec_issuer"], dropna=False)
            .agg(requests=("url", "size"), hosts=("fqdn", "nunique")).reset_index())


def tls_scan_summary(proc) -> pd.DataFrame:
    p = proc / "tls_scan.parquet"
    if not p.exists():
        return pd.DataFrame()
    t = pd.read_parquet(p)
    t = t[t["scan_status"] == "COMPLETED"]
    rows = [{"metric": f"supports_{v}", "hosts": int(t[f"supports_{v}"].fillna(False).sum()), "of": len(t)}
            for v in ("ssl_3_0", "tls_1_0", "tls_1_1", "tls_1_2", "tls_1_3") if f"supports_{v}" in t]
    rows += [{"metric": f"issuer_org={k}", "hosts": int(n), "of": len(t)}
             for k, n in t["cert_issuer_org"].value_counts().items()] if "cert_issuer_org" in t else []
    if len(t):
        a = assess_scan(t)
        rows += [{"metric": f"grade={g}", "hosts": int(n), "of": len(a)} for g, n in a["grade"].value_counts().sort_index().items()]
        wl = a["watchlist"].dropna().str.split(",").explode().value_counts()
        rows += [{"metric": f"ca_watchlist={k}", "hosts": int(n), "of": len(a)} for k, n in wl.items()]
    return pd.DataFrame(rows)


def idle_trackers(df: pd.DataFrame) -> pd.DataFrame:
    """Tracker sites an extension contacted while no test page was open (install / idle phases),
    so the request can't be the page's own."""
    idle = df[df["phase"].isin(IDLE_PHASES) & df["is_tracker"].fillna(False).astype(bool)]
    g = idle.groupby(["ext_id", "mode"])["etld1"]
    return pd.DataFrame({"idle_tracker_etld1s": g.nunique(),
                         "idle_trackers": g.apply(lambda s: ",".join(sorted(s.dropna().unique())))}).reset_index()


def add_proxy_and_store(pe: pd.DataFrame, proc, runs: pd.DataFrame, settings: dict) -> pd.DataFrame:
    """Proxy-override flags per (extension, mode) and CWS listing details per extension."""
    p = proc / "netlog_proxy.parquet"
    if p.exists():
        rp = runs_proxy_table(pd.read_parquet(p), runs, settings)
        agg = rp.groupby(["ext_id", "mode"]).agg(proxy_changed=("proxy_changed", "any"),
                                                 proxy_bypass_requests=("proxy_bypass_requests", "sum"))
        pe = pe.merge(agg.reset_index(), on=["ext_id", "mode"], how="left")
    if STORE_CSV.exists():
        st = pd.read_csv(STORE_CSV)[["ext_id", "users", "rating", "rating_count", "developer",
                                     "data_handled", "declares_no_collection"]]
        pe = pe.merge(st, on="ext_id", how="left")
        # Disclosure check (RQ6): says it collects nothing, yet seeded data left the browser to a
        # destination other than the test pages' own services.
        leaked = pe["leak_dest_hosts"].apply(strict_leak) if "leak_dest_hosts" in pe else False
        pe["disclosure_mismatch"] = pe["declares_no_collection"].fillna(False).astype(bool) & leaked
    return pe


def tls_security(df: pd.DataFrame, proc) -> pd.DataFrame:
    """Per-host TLS/CA grade and findings, with the extensions and categories that contact each host."""
    p = proc / "tls_scan.parquet"
    if not p.exists():
        return pd.DataFrame()
    a = assess_scan(pd.read_parquet(p))
    if a.empty:
        return a
    who = df.groupby("fqdn").agg(n_extensions=("ext_id", "nunique"),
                                 extensions=("ext_name", lambda s: ",".join(sorted(s.dropna().unique()))),
                                 categories=("category", lambda s: ",".join(sorted(s.dropna().unique()))))
    a = a.join(who, on="host")
    a["findings"] = a["findings"].apply(lambda fs: "; ".join(f"[{f['severity']}] {f['detail']}" for f in fs
                                                             if f["severity"] != "info"))
    return a.sort_values(["n_critical", "n_high", "n_medium"], ascending=False)


def ext_tls_grades(df: pd.DataFrame, sec: pd.DataFrame) -> pd.Series:
    """Worst host grade per extension (F < C < B < A- < A)."""
    if sec.empty:
        return pd.Series(dtype=object)
    order = {g: i for i, g in enumerate(["A", "A-", "B", "C", "F"])}
    g = df[["ext_id", "fqdn"]].drop_duplicates().merge(sec[["host", "grade"]], left_on="fqdn", right_on="host")
    g = g[g["grade"].isin(order)]
    return g.groupby("ext_id")["grade"].agg(lambda s: max(s, key=order.get))


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="only browser-log attributions (ext-*)")
    ap.add_argument("--mode", choices=["mitm", "native"], help="restrict to one mode")
    args = ap.parse_args()

    proc = path_setting(settings, "data_processed")
    out = proc / "metrics"
    out.mkdir(parents=True, exist_ok=True)
    reqs = pd.read_parquet(proc / "requests.parquet")
    runs = pd.read_parquet(proc / "runs.parquet")
    leaks_p = proc / "leaks.parquet"
    leaks = pd.read_parquet(leaks_p) if leaks_p.exists() else pd.DataFrame()
    if args.mode:
        reqs, runs = reqs[reqs["mode"] == args.mode], runs[runs["mode"] == args.mode]
        leaks = leaks[leaks["mode"] == args.mode] if len(leaks) else leaks

    df = ext_traffic(reqs, args.strict)
    if df.empty:
        print("no extension traffic outside groundtruth yet; nothing to summarize")
        return
    df = add_party(df, settings)
    pe = per_extension(df, runs, leaks)
    pe = pe.join(opened_tabs(reqs), on=["ext_id", "mode"])
    pe = pe.join(hooked(reqs), on=["ext_id", "mode"])
    for c in ("opened_tab_requests", "opened_tab_etld1s", "opened_tab_tracker_etld1s",
              "hooked_requests", "hooked_etld1s"):
        pe[c] = pe[c].fillna(0).astype(int)
    pe = pe.merge(idle_trackers(df), on=["ext_id", "mode"], how="left")
    pe["idle_tracker_etld1s"] = pe["idle_tracker_etld1s"].fillna(0).astype(int)
    pe = add_proxy_and_store(pe, proc, runs, settings)
    sec = tls_security(df.assign(ext_name=df["ext_id"].map(dict(zip(runs["ext_id"], runs["ext_name"])))), proc)
    pe["tls_grade"] = pe["ext_id"].map(ext_tls_grades(df, sec))
    outputs = {
        "per_extension": pe,
        "per_category": per_category(pe),
        "domains": domains_table(df),
        "top_domains": top_domains(df),
        "category_overlap": category_overlap(df),
        "tls_observed": tls_observed(df),
        "tls_scan_summary": tls_scan_summary(proc),
        "tls_security": sec,
    }
    for name, table in outputs.items():
        table.to_csv(out / f"{name}.csv", index=False)
        print(f"{name:<18} {len(table):>6} rows")
    cols = ["name", "mode", "n_runs", "requests_per_run", "unique_etld1", "unique_etld1_new",
            "pct_plaintext", "pct_tracker_requests", "opened_tab_requests", "hooked_requests"]
    print(pe[[c for c in cols if c in pe]].to_string(index=False, float_format=lambda x: f"{x:.1f}"))


if __name__ == "__main__":
    main()
