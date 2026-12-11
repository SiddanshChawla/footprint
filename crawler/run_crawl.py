"""Batch crawler: runs every (extension, mode, rep) job plus interleaved baselines.

Resumable: jobs that already have a complete run in data/raw are skipped.

Examples:
    .venv/bin/python -m crawler.run_crawl --category groundtruth --quick --headless
    .venv/bin/python -m crawler.run_crawl --ids ddkjiahejlhfcafbddmgiahcphecmpfh --modes mitm
    .venv/bin/python -m crawler.run_crawl                     # full crawl from settings.yaml
    .venv/bin/python -m crawler.run_crawl --dry-run           # print the job list
"""
from __future__ import annotations

import argparse
import json
import time
from collections import Counter

from common.config import load_extensions, load_settings, path_setting
from crawler.session import BASELINE, run_session
from proxy.runner import ensure_mitm_ca
from testpages.server import start_testsite

QUICK = {"install_idle_s": 10, "page_dwell_s": 6, "post_idle_s": 35}


def run_statuses(settings: dict) -> tuple[Counter, Counter]:
    """(complete, degraded) run counts per (ext_id, mode) already on disk."""
    done: Counter = Counter()
    degraded: Counter = Counter()
    for meta_path in path_setting(settings, "data_raw").glob("*/meta.json"):
        try:
            m = json.loads(meta_path.read_text())
        except json.JSONDecodeError:
            continue
        if m.get("status") == "complete":
            done[(m["ext_id"], m["mode"])] += 1
        elif m.get("status") == "degraded":
            degraded[(m["ext_id"], m["mode"])] += 1
    return done, degraded


def build_jobs(rows: list[dict], modes: list[str], reps: dict[str, int], done: Counter,
               degraded: Counter, max_retries: int) -> list[tuple]:
    jobs = []
    for row in rows:
        for mode in modes:
            key = (row["ext_id"], mode)
            if done[key] == 0 and degraded[key] > max_retries:
                print(f"skip {row['ext_id']} {mode}: degraded {degraded[key]}x with no complete run "
                      f"(see meta.json 'health'; delete those runs to retry)")
                continue
            for rep in range(done[key] + 1, reps[mode] + 1):
                jobs.append((row, mode, rep))
    return jobs


def _status(run_dir) -> str:
    return json.loads((run_dir / "meta.json").read_text())["status"]


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--category", nargs="*", help="only these categories")
    ap.add_argument("--ids", nargs="*", help="only these extension IDs")
    ap.add_argument("--modes", default="mitm,native", help="comma list: mitm,native")
    ap.add_argument("--reps-mitm", type=int, default=settings["crawl"]["reps_mitm"])
    ap.add_argument("--reps-native", type=int, default=settings["crawl"]["reps_native"])
    ap.add_argument("--baseline-every", type=int, default=settings["crawl"]["baseline_every"])
    ap.add_argument("--no-baseline", action="store_true")
    ap.add_argument("--headless", action="store_true")
    ap.add_argument("--quick", action="store_true", help=f"short durations for smoke tests {QUICK}")
    ap.add_argument("--max-retries", type=int, default=settings["crawl"].get("max_retries", 1),
                    help="re-run a job this many times if it comes back degraded/failed")
    ap.add_argument("--dry-run", action="store_true")
    args = ap.parse_args()

    if args.headless:
        settings["chrome"]["headless"] = True
    modes = [m.strip() for m in args.modes.split(",") if m.strip()]
    reps = {"mitm": args.reps_mitm, "native": args.reps_native}
    durations = QUICK if args.quick else None

    rows = load_extensions(settings)
    if args.category:
        rows = [r for r in rows if r["category"] in set(args.category)]
    if args.ids:
        rows = [r for r in rows if r["ext_id"] in set(args.ids)]

    max_retries = args.max_retries
    jobs = build_jobs(rows, modes, reps, *run_statuses(settings), max_retries)
    print(f"{len(jobs)} extension jobs ({len(rows)} extensions, modes={modes})")
    if args.dry_run:
        for row, mode, rep in jobs:
            print(f"  {row['ext_id']}  {row['category']:<14} {mode:<6} r{rep}  {row['name']}")
        return
    if not jobs:
        return

    raw = path_setting(settings, "data_raw")
    raw.mkdir(parents=True, exist_ok=True)
    if "mitm" in modes:
        ensure_mitm_ca(settings, raw / "_mitm_ca_init")
    testsite = start_testsite(settings)

    baseline_rep = Counter()
    since_baseline = Counter()

    def baseline(mode: str) -> None:
        baseline_rep[mode] += 1
        for attempt in range(max_retries + 1):
            d = run_session(settings, None, mode, baseline_rep[mode], testsite, durations)
            print(f"  baseline {mode}: {_status(d)}  {d.name}")
            if _status(d) == "complete":
                return

    try:
        if not args.no_baseline:
            for mode in modes:
                baseline(mode)
        for i, (row, mode, rep) in enumerate(jobs, 1):
            for attempt in range(max_retries + 1):
                t0 = time.time()
                d = run_session(settings, row, mode, rep, testsite, durations)
                status = _status(d)
                note = ""
                if status == "degraded":
                    note = "  " + "; ".join(json.loads((d / "meta.json").read_text())["health"].get("reasons", []))
                retry = f" (attempt {attempt + 1})" if attempt else ""
                print(f"[{i}/{len(jobs)}] {status:<8} {row['name']} {mode} r{rep}{retry}  "
                      f"({time.time() - t0:.0f}s)  {d.name}{note}")
                if status == "complete":
                    break
            since_baseline[mode] += 1
            if not args.no_baseline and since_baseline[mode] >= args.baseline_every:
                baseline(mode)
                since_baseline[mode] = 0
    finally:
        testsite.shutdown()


if __name__ == "__main__":
    main()
