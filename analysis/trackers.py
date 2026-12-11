"""Tracker / ad-network domain matching.

Lists (downloaded to data/lists/, refreshed with --refresh):
  EasyList, EasyPrivacy   domain-anchored rules (||domain^) only, so this is a
                          domain-level approximation of the full filter syntax
  Disconnect services     domain -> category, organization
  DuckDuckGo TDS          domain -> owning organization (Tracker Radar). Only entries with
                          default action "block" count as trackers; "ignore" entries are
                          CDNs / embedded content DDG itself lets through (fonts.googleapis.com,
                          gstatic.com, js.stripe.com, ...) and would otherwise flag most of the web.

Usage: .venv/bin/python -m analysis.trackers --refresh   # download lists
"""
from __future__ import annotations

import argparse
import json
import re
from functools import lru_cache
from pathlib import Path

import requests

from analysis.domains import parent_domains
from common.config import load_settings, path_setting

LISTS = {
    "easylist": "https://easylist.to/easylist/easylist.txt",
    "easyprivacy": "https://easylist.to/easylist/easyprivacy.txt",
    "disconnect": "https://raw.githubusercontent.com/disconnectme/disconnect-tracking-protection/master/services.json",
    "ddg_tds": "https://staticcdn.duckduckgo.com/trackerblocking/v6/current/extension-tds.json",
}
# ||domain^ optionally followed by options that don't restrict where it applies.
ABP_DOMAIN_RULE = re.compile(r"^\|\|([a-z0-9.-]+\.[a-z]{2,})\^(?:\$(.*))?$")


def lists_dir() -> Path:
    return path_setting(load_settings(), "lists")


def download_lists(refresh: bool = False) -> None:
    d = lists_dir()
    d.mkdir(parents=True, exist_ok=True)
    for name, url in LISTS.items():
        path = d / (name + (".json" if url.endswith(".json") else ".txt"))
        if path.exists() and not refresh:
            continue
        r = requests.get(url, timeout=120)
        r.raise_for_status()
        path.write_bytes(r.content)
        print(f"downloaded {name} ({len(r.content) // 1024} KB)")


def _abp_domains(path: Path) -> set[str]:
    out = set()
    for line in path.read_text(errors="replace").splitlines():
        m = ABP_DOMAIN_RULE.match(line.strip())
        if not m:
            continue
        opts = m.group(2) or ""
        if "domain=" in opts or "badfilter" in opts:
            continue
        out.add(m.group(1))
    return out


class TrackerMatcher:
    def __init__(self):
        d = lists_dir()
        missing = [n for n in LISTS if not any(d.glob(n + ".*"))]
        if missing:
            download_lists()
        self.abp = {n: _abp_domains(d / f"{n}.txt") for n in ("easylist", "easyprivacy")}

        self.disconnect: dict[str, tuple[str, str]] = {}
        services = json.loads((d / "disconnect.json").read_text())
        for category, entries in services.get("categories", {}).items():
            for entry in entries:
                for org, sites in entry.items():
                    for _home, domains in sites.items():
                        if isinstance(domains, list):
                            for dom in domains:
                                self.disconnect[dom.lower()] = (category, org)

        tds = json.loads((d / "ddg_tds.json").read_text())
        self.ddg_owner: dict[str, str] = {}
        for dom, info in tds.get("trackers", {}).items():
            owner = (info.get("owner") or {}).get("displayName") or (info.get("owner") or {}).get("name")
            if owner:
                self.ddg_owner[dom.lower()] = owner
        for ent_name, ent in tds.get("entities", {}).items():
            for dom in ent.get("domains", []):
                self.ddg_owner.setdefault(dom.lower(), ent.get("displayName") or ent_name)
        self.ddg_trackers = {dom.lower() for dom, info in tds.get("trackers", {}).items()
                             if info.get("default") == "block"}

    @lru_cache(maxsize=200_000)
    def match(self, host: str | None) -> dict:
        """Lists that flag this host (or a parent domain), category, and owner org."""
        if not host:
            return {"tracker_lists": None, "is_tracker": False, "disconnect_category": None, "org": None}
        parents = parent_domains(host.lower()) or [host.lower()]
        hits = []
        for name, doms in self.abp.items():
            if any(p in doms for p in parents):
                hits.append(name)
        disc = next((self.disconnect[p] for p in parents if p in self.disconnect), None)
        if disc and disc[0] not in ("Content",):  # Disconnect "Content" isn't tracking
            hits.append("disconnect")
        if any(p in self.ddg_trackers for p in parents):
            hits.append("ddg")
        org = next((self.ddg_owner[p] for p in parents if p in self.ddg_owner), None) or (disc[1] if disc else None)
        return {
            "tracker_lists": ",".join(hits) or None,
            "is_tracker": bool(hits),
            "disconnect_category": disc[0] if disc else None,
            "org": org,
        }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--refresh", action="store_true")
    ap.add_argument("hosts", nargs="*", help="hosts to test-match")
    args = ap.parse_args()
    download_lists(args.refresh)
    m = TrackerMatcher()
    print({k: len(v) for k, v in m.abp.items()}, "disconnect", len(m.disconnect), "ddg", len(m.ddg_owner))
    for h in args.hosts:
        print(h, m.match(h))


if __name__ == "__main__":
    main()
