"""Per-run health check: did the extension load and actually run?

Signals (all cheap; computed right after the browser closes):
  installed       chrome://extensions-internals lists the extension, not disabled
  sw_seen         CDP saw a chrome-extension://<id> service worker / page target
  content_scripts activity-log content-script injections for this extension
  activity_rows   all activity-log rows for this extension
  netlog_requests NetLog requests with initiator chrome-extension://<id>

A run is "degraded" when the extension isn't installed, or when the manifest
says it should have a service worker / broad content scripts and none ran.
Degraded runs are kept on disk but skipped by analysis, and the crawler retries them.
"""
from __future__ import annotations

import json
import re
import sqlite3
from pathlib import Path

BROAD_MATCHES = {"<all_urls>", "*://*/*", "http://*/*", "https://*/*"}


def read_manifest(ext_path: Path | None) -> dict:
    if not ext_path:
        return {}
    try:
        return json.loads((ext_path / "manifest.json").read_text(encoding="utf-8-sig"))
    except (OSError, json.JSONDecodeError):
        return {}


def activity_counts(db: Path, ext_id: str) -> dict:
    if not db.exists():
        return {"activity_rows": None, "content_scripts": None}
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        table = "activitylog_full"
        rows = con.execute(f"select action_type, count(*) from {table} where extension_id=? group by 1",
                           (ext_id,)).fetchall()
    except sqlite3.Error:
        return {"activity_rows": None, "content_scripts": None}
    finally:
        con.close()
    by_type = dict(rows)
    return {"activity_rows": sum(by_type.values()), "content_scripts": by_type.get(3, 0)}


def check(run_dir: Path, ext_id: str | None, ext_path: Path | None, installed: list[dict] | None) -> dict:
    if ext_id is None:  # baseline: nothing but component extensions should be installed
        extra = [e["id"] for e in installed or [] if e.get("location") == "COMMAND_LINE"]
        return {"ok": not extra, "reasons": [f"unexpected extensions {extra}"] if extra else []}

    manifest = read_manifest(ext_path)
    expect_sw = bool(manifest.get("background", {}).get("service_worker"))
    matches = {m for cs in manifest.get("content_scripts", []) for m in cs.get("matches", [])}
    expect_cs = bool(matches & BROAD_MATCHES)

    entry = next((e for e in installed or [] if e.get("id") == ext_id), None)
    cdp_text = (run_dir / "cdp.jsonl").read_text(errors="replace") if (run_dir / "cdp.jsonl").exists() else ""
    sw_seen = f"chrome-extension://{ext_id}/" in cdp_text
    netlog = run_dir / "netlog.json"
    nl_text = netlog.read_text(errors="replace") if netlog.exists() else ""
    nl_requests = len(re.findall(r'"initiator":\s*"chrome-extension://' + ext_id, nl_text))

    h = {
        "installed": entry is not None,
        "disable_reasons": (entry or {}).get("disable_reasons"),
        "expect_service_worker": expect_sw,
        "expect_broad_content_scripts": expect_cs,
        "sw_seen": sw_seen,
        "netlog_requests": nl_requests,
        **activity_counts(run_dir / "activity.sqlite", ext_id),
    }
    reasons = []
    if installed is None:
        reasons.append("extension inventory unavailable")
    elif entry is None:
        reasons.append("extension not installed")
    elif entry.get("disable_reasons"):
        reasons.append(f"extension disabled: {entry['disable_reasons']}")
    if expect_sw and not sw_seen and not nl_requests:
        reasons.append("service worker never seen")
    if expect_cs and not h["content_scripts"]:
        reasons.append("broad content scripts never injected")
    h["ok"] = not reasons
    h["reasons"] = reasons
    return h
