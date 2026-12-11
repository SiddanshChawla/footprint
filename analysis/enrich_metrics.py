"""Add the newer columns to existing metrics CSVs without the raw crawl data.

`make analyze` computes everything from data/raw/, which only lives on the
machine that ran the crawl. This fills in what can be derived from the
committed CSVs plus local data, leaving every existing column untouched:

  domains.csv        + party (first / third)
  per_extension.csv  + pct_first_party, third_party_etld1s   (exact: domains.csv
                       request counts add up to per_extension.csv's)
                     + idle_tracker_etld1s, idle_trackers   (tracker sites seen while no
                       test page was open, from domains.csv phases)
                     + users, rating, rating_count, developer, data_handled,
                       declares_no_collection, disclosure_mismatch   (store_metadata.csv;
                       mismatch = declares no collection but leaked seeded data, strict)
                     + proxy_changed, proxy_bypass_requests, proxy_runs   (from
                       whatever runs exist in this machine's data/raw/; blank if none)
  proxy_changes.csv  per-run proxy verdicts behind those columns

Column names match what `make analyze` writes, so the figures and the
dashboard read them the same way. Safe to re-run.

Usage: .venv/bin/python -m analysis.enrich_metrics      (make enrich)
"""
from __future__ import annotations

import json

import pandas as pd

from analysis.first_party import add_party
from analysis.leaks import IDLE_PHASES, strict_leak
from analysis.normalize import load_run_tables
from analysis.proxy_check import proxy_summary
from common.config import load_settings, path_setting
from extensions.store import CSV_PATH as STORE_CSV

PARTY_COLS = ["pct_first_party", "third_party_etld1s", "idle_tracker_etld1s", "idle_trackers"]
STORE_COLS = ["users", "rating", "rating_count", "developer", "data_handled", "declares_no_collection"]
PROXY_COLS = ["proxy_changed", "proxy_bypass_requests", "proxy_runs"]
ADDED = PARTY_COLS + STORE_COLS + ["disclosure_mismatch"] + PROXY_COLS


def party_columns(domains: pd.DataFrame, settings: dict) -> tuple[pd.DataFrame, pd.DataFrame]:
    """domains with a party column, and per (ext_id, mode) first-party share and third-party site count."""
    d = add_party(domains.drop(columns=["party"], errors="ignore"), settings)
    g = d.assign(first_req=d["requests"].where(d["party"] == "first", 0)).groupby(["ext_id", "mode"])
    per = pd.DataFrame({
        "pct_first_party": 100 * g["first_req"].sum() / g["requests"].sum(),
        "third_party_etld1s": d[d["party"] == "third"].groupby(["ext_id", "mode"])["etld1"].nunique(),
    })
    per["third_party_etld1s"] = per["third_party_etld1s"].fillna(0).astype(int)
    return d, per.reset_index()


def idle_trackers(domains: pd.DataFrame) -> pd.DataFrame:
    """Tracker sites seen in an install/idle phase (no test page open), per (ext_id, mode)."""
    phases = domains["phases"].fillna("").str.split(",")
    idle = domains[domains["is_tracker"].fillna(False).astype(bool) & phases.apply(lambda p: bool(set(p) & set(IDLE_PHASES)))]
    g = idle.groupby(["ext_id", "mode"])["etld1"]
    return pd.DataFrame({"idle_tracker_etld1s": g.nunique(),
                         "idle_trackers": g.apply(lambda s: ",".join(sorted(s.unique())))}).reset_index()


def proxy_runs(settings: dict, ext_ids: set[str]) -> pd.DataFrame:
    """proxy_summary for every complete local run of a study extension."""
    raw = path_setting(settings, "data_raw")
    rows = []
    for meta_path in sorted(raw.glob("*/meta.json")):
        meta = json.loads(meta_path.read_text())
        if meta.get("status") != "complete" or meta.get("ext_id") not in ext_ids:
            continue
        proxy = load_run_tables(settings, meta_path.parent).get("netlog_proxy")
        s = proxy_summary(proxy, meta["mode"], settings)
        quick = (meta.get("durations") or {}).get("page_dwell_s", settings["session"]["page_dwell_s"]) < settings["session"]["page_dwell_s"]
        rows.append({"run_id": meta["run_id"], "ext_id": meta["ext_id"], "mode": meta["mode"],
                     "profile": "quick" if quick else "standard",
                     **{k: (json.dumps(v) if isinstance(v, list) else v) for k, v in s.items()}})
    return pd.DataFrame(rows, columns=["run_id", "ext_id", "mode", "profile", "proxy_changed", "proxy_configs",
                                       "proxy_bypass_requests", "proxy_targets"])


def enrich(settings: dict) -> dict[str, pd.DataFrame]:
    metrics = path_setting(settings, "data_processed") / "metrics"
    pe = pd.read_csv(metrics / "per_extension.csv").drop(columns=ADDED, errors="ignore")
    domains, party = party_columns(pd.read_csv(metrics / "domains.csv"), settings)
    pe = pe.merge(party, on=["ext_id", "mode"], how="left")
    pe = pe.merge(idle_trackers(domains), on=["ext_id", "mode"], how="left")
    pe["idle_tracker_etld1s"] = pe["idle_tracker_etld1s"].fillna(0).astype(int)

    if STORE_CSV.exists():
        pe = pe.merge(pd.read_csv(STORE_CSV)[["ext_id"] + STORE_COLS], on="ext_id", how="left")
        pe["disclosure_mismatch"] = (pe["declares_no_collection"].fillna(False).astype(bool)
                                     & pe["leak_dest_hosts"].apply(strict_leak))

    runs = proxy_runs(settings, set(pe["ext_id"]))
    if len(runs):
        agg = runs.groupby(["ext_id", "mode"]).agg(proxy_changed=("proxy_changed", "any"),
                                                   proxy_bypass_requests=("proxy_bypass_requests", "sum"),
                                                   proxy_runs=("run_id", "size"))
        pe = pe.merge(agg.reset_index(), on=["ext_id", "mode"], how="left")
    return {"per_extension": pe, "domains": domains, "proxy_changes": runs}


def main() -> None:
    settings = load_settings()
    metrics = path_setting(settings, "data_processed") / "metrics"
    out = enrich(settings)
    for name, df in out.items():
        df.to_csv(metrics / f"{name}.csv", index=False)
        print(f"{name:<14} {len(df):>5} rows")
    pe = out["per_extension"]
    m = pe[pe["mode"] == "mitm"]
    print(f"first-party share computed for {m['pct_first_party'].notna().sum()} of {len(m)} extensions (mitm)")
    if "disclosure_mismatch" in m:
        print("disclosure mismatch:", ", ".join(m.loc[m["disclosure_mismatch"], "name"]) or "none")
    if "proxy_changed" in m:
        measured = pe[pe["proxy_changed"].notna()]
        print(f"proxy measured for {measured['ext_id'].nunique()} extensions; changed: "
              + (", ".join(sorted(measured.loc[measured['proxy_changed'].astype(bool), 'name'].unique())) or "none"))


if __name__ == "__main__":
    main()
