"""Parse every complete run in data/raw into Parquet tables in data/processed.

Per-run results are cached in data/processed/runs/<run_id>/ so re-running only
parses new runs. Combined tables:
  runs.parquet  netlog_requests.parquet  netlog_sockets.parquet  netlog_proxy.parquet
  cdp_requests.parquet  mitm_flows.parquet  mitm_ws.parquet  phases.parquet
  activity.parquet (extension activity log: API calls, content scripts, DOM-triggered loads)

Only runs with status "complete" are parsed; "degraded" runs (extension didn't
load or run, see meta.json health) and "failed" runs are skipped.

Usage: .venv/bin/python -m analysis.normalize [--force]
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path

import pandas as pd

from analysis.loaders import load_activity, load_cdp, load_meta, load_mitm, load_phases, parse_netlog
from common.config import load_settings, path_setting

TABLES = ["netlog_requests", "netlog_sockets", "netlog_proxy", "cdp_requests", "mitm_flows", "mitm_ws", "phases", "activity"]
# Bump when a parser's output columns change, so cached runs are re-parsed.
# 2: cdp_requests gained target_id / tab_id.
# 4: netlog_proxy table; netlog_sockets gained cert_chain.
CACHE_VERSION = "4"


def parse_run(run_dir) -> dict[str, pd.DataFrame]:
    nl_req, nl_sock, nl_proxy = parse_netlog(run_dir / "netlog.json")
    flows, ws = load_mitm(run_dir / "mitm.jsonl")
    return {
        "netlog_requests": nl_req, "netlog_sockets": nl_sock, "netlog_proxy": nl_proxy,
        "cdp_requests": load_cdp(run_dir / "cdp.jsonl"),
        "mitm_flows": flows, "mitm_ws": ws,
        "phases": load_phases(run_dir / "phases.jsonl"),
        "activity": load_activity(run_dir / "activity.sqlite"),
    }


def load_run_tables(settings: dict, run_dir: Path, force: bool = False) -> dict[str, pd.DataFrame]:
    """Parsed tables for one run, cached in data/processed/runs/<run_id>/."""
    run_cache = path_setting(settings, "data_processed") / "runs" / run_dir.name
    done = run_cache / "_done"
    stale = (not all((run_cache / f"{t}.parquet").exists() for t in TABLES)
             or not done.exists() or done.read_text().strip() != CACHE_VERSION)
    if force or stale:
        print(f"parsing {run_dir.name}")
        tables = parse_run(run_dir)
        run_cache.mkdir(parents=True, exist_ok=True)
        for name, df in tables.items():
            df.to_parquet(run_cache / f"{name}.parquet", index=False)
        done.write_text(CACHE_VERSION)
        return tables
    return {name: pd.read_parquet(run_cache / f"{name}.parquet") for name in TABLES}


def meta_row(meta: dict) -> dict:
    """Flat meta.json fields for runs.parquet.

    install_tabs: CDP target IDs of tabs open after the install phase other than the crawler's
    own tab, i.e. tabs the extension opened at install (onboarding / welcome pages)."""
    tabs = meta.get("tabs_after_install") or []
    install_tabs = ",".join(t["handle"] for t in tabs if not t.get("main") and t.get("handle")
                            and not str(t.get("url", "")).startswith("chrome-extension://"))
    return ({k: v for k, v in meta.items() if not isinstance(v, (list, dict))}
            | {"durations": json.dumps(meta.get("durations")), "health": json.dumps(meta.get("health")),
               "install_tabs": install_tabs or None})


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--force", action="store_true", help="re-parse cached runs")
    args = ap.parse_args()

    raw = path_setting(settings, "data_raw")
    out = path_setting(settings, "data_processed")
    cache = out / "runs"
    cache.mkdir(parents=True, exist_ok=True)

    metas, combined = [], {t: [] for t in TABLES}
    for meta_path in sorted(raw.glob("*/meta.json")):
        run_dir = meta_path.parent
        meta = load_meta(run_dir)
        if meta.get("status") != "complete":
            continue
        metas.append(meta_row(meta))
        tables = load_run_tables(settings, run_dir, force=args.force)
        for name in TABLES:
            df = tables[name]
            if len(df):
                df.insert(0, "run_id", meta["run_id"])
                combined[name].append(df)

    runs = pd.DataFrame(metas)
    runs.to_parquet(out / "runs.parquet", index=False)
    for name, parts in combined.items():
        df = pd.concat(parts, ignore_index=True) if parts else pd.DataFrame()
        df.to_parquet(out / f"{name}.parquet", index=False)
        print(f"{name:<16} {len(df):>8} rows")
    print(f"{len(runs)} complete runs -> {out}")


if __name__ == "__main__":
    main()
