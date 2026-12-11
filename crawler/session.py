"""One measurement run: fresh profile, zero or one extension, fixed workload.

Output directory data/raw/<run_id>/:
  meta.json        run info + status (complete/failed); written last
  phases.jsonl     timestamps of phase and page transitions
  canaries.json    canary + persona values per page
  netlog.json      Chrome NetLog (layer 1)
  cdp.jsonl        CDP network events per target (layer 2)
  mitm.jsonl       mitmproxy flow records (layer 3, mitm mode only)
  flows.mitm       raw mitmproxy flows (optional)
  testsite.jsonl   server-side receipts for *.cnstest.test (ground truth)
  activity.sqlite  Chrome extension activity log (content scripts, DOM-triggered loads)

meta.json "status": complete | degraded (extension didn't load/run, see
meta["health"]) | failed (exception).
"""
from __future__ import annotations

import json
import platform
import shutil
import time
import traceback
from pathlib import Path

from selenium.common.exceptions import TimeoutException, WebDriverException

from common.canary import make_canary, persona
from common.certs import ensure_testsite_cert, spki_hash_from_pem
from common.config import ROOT, load_chrome_install, load_workload, path_setting
from selenium.webdriver.common.by import By

from crawler import health
from crawler.cdp_logger import CDPLogger
from crawler.chrome_setup import build_driver, chrome_args, debugger_address
from crawler.workload import run_actions
from proxy.runner import MitmProxy

BASELINE = "baseline"


def extension_path(settings: dict, row: dict) -> Path:
    if row["source"] == "cws":
        p = path_setting(settings, "crx") / row["ext_id"] / "unpacked"
        if not p.exists():
            raise FileNotFoundError(f"{row['ext_id']} not downloaded; run python -m extensions.download")
        return p
    return ROOT / row["source"]


class PhaseLog:
    def __init__(self, path: Path):
        self.path = path

    def mark(self, event: str, **kw) -> None:
        with open(self.path, "a") as f:
            f.write(json.dumps({"ts": time.time(), "event": event, **kw}) + "\n")


def _ensure_main_tab(driver, main_handle: str) -> None:
    try:
        if driver.current_window_handle != main_handle:
            driver.switch_to.window(main_handle)
    except WebDriverException:
        driver.switch_to.window(main_handle)


def _list_tabs(driver, main_handle: str) -> list[dict]:
    """URLs of all tabs (extensions often open onboarding/welcome pages)."""
    tabs = []
    for h in driver.window_handles:
        try:
            driver.switch_to.window(h)
            tabs.append({"handle": h, "url": driver.current_url, "main": h == main_handle})
        except WebDriverException as e:
            tabs.append({"handle": h, "error": e.msg})
    driver.switch_to.window(main_handle)
    return tabs


def _installed_extensions(driver) -> list[dict] | None:
    """Inventory from chrome://extensions-internals (JSON text in the page body)."""
    try:
        driver.get("chrome://extensions-internals")
        data = json.loads(driver.find_element(By.TAG_NAME, "body").text)
    except (WebDriverException, json.JSONDecodeError):
        return None
    keep = ("id", "name", "version", "location", "manifest_version", "disable_reasons")
    return [{k: e.get(k) for k in keep} for e in data]


def _copy_activity_log(profile_dir: Path, run_dir: Path) -> None:
    src = profile_dir / "Default" / "Extension Activity"
    if src.exists():
        shutil.copyfile(src, run_dir / "activity.sqlite")


def run_session(
    settings: dict,
    row: dict | None,
    mode: str,
    rep: int,
    testsite,
    durations: dict | None = None,
) -> Path:
    """Run one session. row=None means a no-extension baseline."""
    sess = {**settings["session"], **(durations or {})}
    ext_id = row["ext_id"] if row else BASELINE
    run_id = f"{time.strftime('%Y%m%dT%H%M%S')}_{ext_id}_{mode}_r{rep}"
    run_dir = path_setting(settings, "data_raw") / run_id
    run_dir.mkdir(parents=True)
    profile_dir = path_setting(settings, "profiles") / run_id
    domain = settings["testsite"]["domain"]

    meta = {
        "run_id": run_id,
        "ext_id": ext_id,
        "ext_name": row["name"] if row else None,
        "category": row["category"] if row else BASELINE,
        "mode": mode,
        "rep": rep,
        "chrome_version": load_chrome_install(settings)["version"],
        "host": platform.node(),
        "durations": {k: sess[k] for k in ("install_idle_s", "page_dwell_s", "post_idle_s")},
        "started": time.time(),
        "status": "running",
    }
    (run_dir / "meta.json").write_text(json.dumps(meta, indent=2))
    phases = PhaseLog(run_dir / "phases.jsonl")
    canaries: list[dict] = []

    proxy = driver = cdp = None
    testsite.set_log(run_dir / "testsite.jsonl")
    try:
        ext_paths = [extension_path(settings, row)] if row else []
        testsite_cert, _ = ensure_testsite_cert(path_setting(settings, "certs"), domain)
        pins = [spki_hash_from_pem(testsite_cert)]

        if mode == "mitm":
            proxy = MitmProxy(settings, run_dir)
            proxy.start()
            pins.append(spki_hash_from_pem(proxy.ca_path))

        args = chrome_args(
            settings, profile_dir, run_dir / "netlog.json", ext_paths, mode, pins,
            proxy.address if proxy else None,
        )
        meta["chrome_args"] = args
        phases.mark("browser_launch")
        driver = build_driver(settings, args)
        cdp = CDPLogger(debugger_address(driver), run_dir / "cdp.jsonl")
        cdp.start()
        main = driver.current_window_handle

        # Phase 1: install / idle. Captures install pings and onboarding tabs.
        phases.mark("phase_start", phase="install_idle")
        time.sleep(sess["install_idle_s"])
        meta["tabs_after_install"] = _list_tabs(driver, main)

        # Phase 2: browse the fixed page list.
        phases.mark("phase_start", phase="browse")
        for idx, page in enumerate(load_workload(settings)):
            canary = make_canary(run_id, page["name"])
            values = persona(canary, domain)
            url = page["url"].format(canary=canary, testsite=domain)
            _ensure_main_tab(driver, main)
            phases.mark("page_start", page=page["name"], page_idx=idx, url=url, canary=canary)
            load_error = None
            try:
                driver.get(url)
            except TimeoutException:
                load_error = "timeout"
                driver.execute_script("window.stop();")
            except WebDriverException as e:
                load_error = e.msg
            result = run_actions(driver, page.get("actions", []), values, sess["page_dwell_s"],
                                 sess.get("typing_delay_ms", 40) / 1000)
            canaries.append({
                "page": page["name"], "page_idx": idx, "url": url, "canary": canary,
                "values": {"canary": canary, **values}, "typed": result["typed"],
                "actions": result["actions"], "load_error": load_error,
            })
            phases.mark("page_end", page=page["name"], page_idx=idx)

        # Phase 3: post-browse idle on a blank page (periodic beacons, batching).
        _ensure_main_tab(driver, main)
        driver.get("about:blank")
        phases.mark("phase_start", phase="post_idle")
        time.sleep(sess["post_idle_s"])
        phases.mark("phase_end", phase="post_idle")
        meta["tabs_at_end"] = _list_tabs(driver, main)
        meta["installed_extensions"] = _installed_extensions(driver)
        meta["status"] = "complete"
    except Exception as e:
        meta["status"] = "failed"
        meta["error"] = f"{e!r}"
        meta["traceback"] = traceback.format_exc()
    finally:
        (run_dir / "canaries.json").write_text(json.dumps(canaries, indent=2))
        if cdp:
            cdp.stop()
            meta["cdp_errors"] = cdp.errors[:50]
        if driver:
            try:
                driver.quit()  # graceful close finalizes netlog.json
            except WebDriverException:
                pass
        if proxy:
            proxy.stop()
        testsite.set_log(None)
        _copy_activity_log(profile_dir, run_dir)
        if meta["status"] == "complete":
            try:
                meta["health"] = health.check(
                    run_dir, row["ext_id"] if row else None,
                    extension_path(settings, row) if row else None,
                    meta.get("installed_extensions"),
                )
                if not meta["health"]["ok"]:
                    meta["status"] = "degraded"
            except Exception as e:  # a broken check shouldn't discard the run
                meta["health"] = {"ok": None, "error": repr(e)}
        if not sess.get("keep_profile"):
            shutil.rmtree(profile_dir, ignore_errors=True)
        meta["finished"] = time.time()
        (run_dir / "meta.json").write_text(json.dumps(meta, indent=2))
    return run_dir
