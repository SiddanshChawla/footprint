"""Background measurement jobs for the dashboard.

One worker thread runs jobs in order (the crawler owns fixed ports: the
mitmproxy port and the test-site port, so sessions can't overlap). Each job:

  1. download   CRX from the Chrome Web Store (skipped for local/ground-truth rows)
  2. baseline   fresh no-extension baseline per mode if the latest is stale
  3. run_*      one Chrome session per (mode, rep); while it runs, phases.jsonl
                and cdp.jsonl are tailed so the dashboard shows page progress and
                extension requests as they happen
  4. analyze    after every finished run, so results fill in progressively
  5. tls        sslyze scan of the hosts the extension contacted (graded by
                analysis/tls_security.py: protocols, ciphers, vulnerabilities, CA watchlist)

Every step is reported as an event; the server streams events to the browser.
"""
from __future__ import annotations

import copy
import itertools
import json
import queue
import threading
import time
import traceback
from dataclasses import dataclass, field
from pathlib import Path

from analysis.loaders import _stack_urls, ext_id_of
from analysis.domains import host_of
from common.config import load_extensions, path_setting
from crawler.session import run_session
from dashboard.results import all_run_metas, analyze_extension, parse_extension_id
from extensions.download import download_one

PROFILES = {
    "quick": {"label": "Quick (~5 min)", "reps": {"mitm": 1, "native": 1},
              "durations": {"install_idle_s": 10, "page_dwell_s": 6, "post_idle_s": 35}},
    "standard": {"label": "Standard (~30 min)", "reps": None, "durations": None},  # settings.yaml values
}
BASELINE_MAX_AGE_S = 6 * 3600
_ids = itertools.count(1)


@dataclass
class Job:
    ext_id: str
    source_text: str
    profile: str
    category: str | None
    force_new: bool
    id: str = field(default_factory=lambda: f"job{next(_ids)}")
    created: float = field(default_factory=time.time)
    status: str = "queued"          # queued | running | done | error
    stage: str | None = None
    events: list[dict] = field(default_factory=list)
    plan: list[dict] = field(default_factory=list)
    error: str | None = None

    def emit(self, type_: str, **data) -> None:
        self.events.append({"seq": len(self.events), "ts": time.time(), "type": type_, **data})

    def set_stage(self, key: str, status: str, detail: str | None = None) -> None:
        for s in self.plan:
            if s["key"] == key:
                s["status"] = status
                if detail is not None:
                    s["detail"] = detail
        self.stage = key
        self.emit("stage", key=key, status=status, detail=detail, plan=self.plan)

    def public(self) -> dict:
        return {"id": self.id, "ext_id": self.ext_id, "profile": self.profile, "status": self.status,
                "stage": self.stage, "created": self.created, "plan": self.plan, "error": self.error,
                "events": len(self.events)}


class RunTailer:
    """Follows a live run directory and turns new log lines into dashboard events."""

    def __init__(self, job: Job, ext_id: str | None, pages_total: int):
        self.job, self.ext_id, self.pages_total = job, ext_id, pages_total
        self.offsets: dict[str, int] = {}
        self.total = 0
        self.hosts: set[str] = set()
        self.ext_requests = 0

    def _new_lines(self, path: Path) -> list[str]:
        if not path.exists():
            return []
        with open(path, "rb") as f:
            f.seek(self.offsets.get(path.name, 0))
            data = f.read()
        # Only consume complete lines; a partial last line is read next time.
        cut = data.rfind(b"\n") + 1
        self.offsets[path.name] = self.offsets.get(path.name, 0) + cut
        return data[:cut].decode("utf-8", "replace").splitlines()

    def poll(self, run_dir: Path, run_key: str) -> None:
        for line in self._new_lines(run_dir / "phases.jsonl"):
            e = json.loads(line)
            if e["event"] == "phase_start":
                self.job.emit("progress", run=run_key, phase=e["phase"], page=None,
                              page_idx=None, pages_total=self.pages_total)
            elif e["event"] == "page_start":
                self.job.emit("progress", run=run_key, phase="browse", page=e["page"],
                              page_idx=e["page_idx"], pages_total=self.pages_total)

        items = []
        for line in self._new_lines(run_dir / "cdp.jsonl"):
            if '"Network.requestWillBeSent"' not in line:
                continue
            r = json.loads(line)
            p = r.get("params", {})
            url = p.get("request", {}).get("url", "")
            if not url.startswith(("http://", "https://", "ws://", "wss://")):
                continue
            self.total += 1
            host = host_of(url)
            if host:
                self.hosts.add(host)
            if not self.ext_id:
                continue
            init = p.get("initiator", {})
            stack_exts = {ext_id_of(u) for u in _stack_urls(init.get("stack")) + [init.get("url")]}
            if ext_id_of(r.get("target_url")) == self.ext_id:
                label = "ext-background"
            elif self.ext_id in stack_exts:
                label = "ext-content-script" if p.get("type") in ("Fetch", "XHR", "Ping", "WebSocket") else "ext-injected"
            else:
                continue
            self.ext_requests += 1
            items.append({"t": p.get("wallTime") or r["t"], "label": label, "method": p.get("request", {}).get("method"),
                          "host": host, "url": url[:200], "type": p.get("type")})
        self.job.emit("live", run=run_key, total_requests=self.total, distinct_hosts=len(self.hosts),
                      ext_requests=self.ext_requests, items=items[-50:])


class JobManager:
    def __init__(self, settings: dict):
        self.settings = copy.deepcopy(settings)
        self.settings["chrome"]["headless"] = True
        self.jobs: dict[str, Job] = {}
        self.queue: queue.Queue[Job] = queue.Queue()
        self.testsite = None
        self._worker = threading.Thread(target=self._loop, name="dashboard-jobs", daemon=True)
        self._worker.start()

    # --- public -------------------------------------------------------------------
    def submit(self, text: str, profile: str = "quick", category: str | None = None,
               force_new: bool = False) -> Job:
        ext_id = parse_extension_id(text)
        if not ext_id:
            raise ValueError("No Chrome extension ID found. Paste a Chrome Web Store link or a 32-letter ID (a-p).")
        if profile not in PROFILES:
            raise ValueError(f"Unknown profile {profile!r}")
        active = self.active_job_for(ext_id)
        if active:
            return active
        job = Job(ext_id=ext_id, source_text=text[:300], profile=profile, category=category, force_new=force_new)
        self.jobs[job.id] = job
        job.emit("queued", position=self.queue.qsize() + (1 if self._busy() else 0))
        self.queue.put(job)
        return job

    def active_job_for(self, ext_id: str) -> Job | None:
        return next((j for j in self.jobs.values() if j.ext_id == ext_id and j.status in ("queued", "running")), None)

    def _busy(self) -> bool:
        return any(j.status == "running" for j in self.jobs.values())

    # --- worker -------------------------------------------------------------------
    def _loop(self) -> None:
        while True:
            job = self.queue.get()
            job.status = "running"
            try:
                self._run(job)
                job.status = "done"
                job.emit("done")
            except Exception as e:
                job.status = "error"
                job.error = f"{type(e).__name__}: {e}"
                job.emit("error", message=job.error, traceback=traceback.format_exc()[-2000:])

    def _ensure_testsite(self):
        if self.testsite is None:
            from testpages.server import start_testsite
            self.testsite = start_testsite(self.settings)
        return self.testsite

    def _row_for(self, job: Job) -> dict:
        row = next((r for r in load_extensions(self.settings) if r["ext_id"] == job.ext_id), None)
        if row:
            row = dict(row)
            if job.category:
                row["category"] = job.category
            return row
        return {"ext_id": job.ext_id, "name": job.ext_id, "category": job.category or "uncategorized",
                "source": "cws", "notes": "added from dashboard"}

    def _plan(self, job: Job, row: dict) -> tuple[list[tuple[str, int]], dict | None, bool]:
        prof = PROFILES[job.profile]
        reps = prof["reps"] or {"mitm": self.settings["crawl"]["reps_mitm"],
                                "native": self.settings["crawl"]["reps_native"]}
        metas = all_run_metas(self.settings)
        have = {mode: sum(1 for m in metas if m.get("ext_id") == job.ext_id and m.get("mode") == mode
                          and m.get("status") == "complete") for mode in reps}
        runs = []
        for mode, n in reps.items():
            start = 0 if job.force_new else have[mode]
            runs += [(mode, have[mode] + i + 1) for i in range(max(0, n - start))]
        now = time.time()
        stale_modes = []
        for mode in {m for m, _ in runs}:
            fresh = [m for m in metas if m.get("ext_id") == "baseline" and m.get("mode") == mode
                     and m.get("status") == "complete" and now - (m.get("finished") or 0) < BASELINE_MAX_AGE_S]
            if not fresh:
                stale_modes.append(mode)
        return runs, prof["durations"], stale_modes

    def _run(self, job: Job) -> None:
        s = self.settings
        row = self._row_for(job)
        runs, durations, baseline_modes = self._plan(job, row)
        job.plan = ([{"key": "download", "label": "Download extension", "status": "pending"}]
                    + [{"key": f"baseline_{m}", "label": f"Baseline ({m})", "status": "pending"} for m in baseline_modes]
                    + [{"key": f"run_{m}_r{r}", "label": f"Run {m} #{r}", "status": "pending"} for m, r in runs]
                    + [{"key": "tls", "label": "TLS + CA security scan of contacted hosts", "status": "pending"},
                       {"key": "analyze", "label": "Final analysis", "status": "pending"}])
        job.emit("plan", plan=job.plan, profile=job.profile)

        # 1. download
        job.set_stage("download", "running")
        if row["source"] == "cws":
            meta = download_one(job.ext_id, path_setting(s, "crx"), self._prodversion(), force=False)
            row["name"] = meta.get("name") or row["name"]
            job.emit("extension", name=meta.get("name"), version=meta.get("version"),
                     manifest_version=meta.get("manifest_version"), permissions=meta.get("permissions"),
                     host_permissions=meta.get("host_permissions"))
            detail = f"{meta.get('name')} v{meta.get('version')}"
            if meta.get("manifest_version") != 3:
                detail += " (not MV3)"
        else:
            detail = f"local: {row['source']}"
        job.set_stage("download", "done", detail)
        if not runs:
            job.emit("log", message="Enough complete runs on disk for this profile; re-analyzing only "
                                    "(tick 're-crawl' to collect new runs).")

        if runs and "mitm" in {m for m, _ in runs}:
            from proxy.runner import ensure_mitm_ca
            ensure_mitm_ca(s, path_setting(s, "data_raw") / "_mitm_ca_init")
        testsite = self._ensure_testsite() if runs else None
        pages_total = len(self._workload())

        # 2. baselines
        for mode in baseline_modes:
            key = f"baseline_{mode}"
            job.set_stage(key, "running")
            run_dir = self._session(job, key, None, mode, self._next_baseline_rep(mode), testsite, durations, pages_total)
            job.set_stage(key, "done" if self._status(run_dir) == "complete" else "warning", self._status(run_dir))

        # 3. extension runs, analyzing after each
        for mode, rep in runs:
            key = f"run_{mode}_r{rep}"
            job.set_stage(key, "running")
            status = None
            for attempt in range(s["crawl"].get("max_retries", 1) + 1):
                run_dir = self._session(job, key, row, mode, rep, testsite, durations, pages_total)
                status = self._status(run_dir)
                if status == "complete":
                    break
                reasons = json.loads((run_dir / "meta.json").read_text()).get("health", {}) or {}
                job.emit("log", message=f"{key} attempt {attempt + 1}: {status} {reasons.get('reasons', '')}")
            job.set_stage(key, "done" if status == "complete" else "warning", status)
            self._analyze(job, row)

        # 4. TLS scan of contacted hosts
        job.set_stage("tls", "running")
        result = self._analyze(job, row, emit=False)
        from analysis.tls_scan import scan_hosts, targets_from_urls
        hosts = targets_from_urls((r.get("url") or "" for r in result.get("requests", [])),
                                  exclude_suffix=s["testsite"]["domain"])
        if hosts:
            scan_hosts(hosts, path_setting(s, "data_processed") / "tls_scan.parquet",
                       progress=lambda msg: job.emit("log", message=f"tls: {msg.strip()}"))
        job.set_stage("tls", "done", f"{len(hosts)} hosts")

        # 5. final analysis
        job.set_stage("analyze", "running")
        self._analyze(job, row)
        job.set_stage("analyze", "done")

    # --- helpers --------------------------------------------------------------------
    def _session(self, job, key, row, mode, rep, testsite, durations, pages_total) -> Path:
        holder: dict = {}
        started = time.time()
        t = threading.Thread(target=lambda: holder.update(
            run_dir=run_session(self.settings, row, mode, rep, testsite, durations)), daemon=True)
        t.start()
        tailer = RunTailer(job, row["ext_id"] if row else None, pages_total)
        suffix = f"_{row['ext_id'] if row else 'baseline'}_{mode}_r{rep}"
        run_dir = None
        while t.is_alive():
            time.sleep(1.5)
            if run_dir is None:
                run_dir = self._find_run_dir(suffix, started)
                if run_dir:
                    job.emit("run_started", run=key, run_id=run_dir.name)
            if run_dir:
                tailer.poll(run_dir, key)
        t.join()
        run_dir = holder.get("run_dir") or run_dir
        if run_dir is None:
            raise RuntimeError(f"{key}: session produced no run directory")
        tailer.poll(run_dir, key)
        meta = json.loads((run_dir / "meta.json").read_text())
        job.emit("run_finished", run=key, run_id=run_dir.name, status=meta["status"],
                 health=meta.get("health"), error=meta.get("error"))
        return run_dir

    def _analyze(self, job: Job, row: dict, emit: bool = True) -> dict:
        result = analyze_extension(self.settings, job.ext_id, row.get("category"))
        if emit:
            job.emit("result", ext_id=job.ext_id, status=result.get("status"), summary=result.get("summary"))
        return result

    def _find_run_dir(self, suffix: str, started: float) -> Path | None:
        raw = path_setting(self.settings, "data_raw")
        cands = [p for p in raw.glob(f"*{suffix}") if p.is_dir() and p.stat().st_mtime >= started - 2]
        return max(cands, key=lambda p: p.stat().st_mtime) if cands else None

    def _status(self, run_dir: Path) -> str:
        return json.loads((run_dir / "meta.json").read_text())["status"]

    def _next_baseline_rep(self, mode: str) -> int:
        return 1 + sum(1 for m in all_run_metas(self.settings) if m.get("ext_id") == "baseline" and m.get("mode") == mode)

    def _prodversion(self) -> str:
        from common.config import load_chrome_install
        return load_chrome_install(self.settings)["version"]

    def _workload(self) -> list[dict]:
        from common.config import load_workload
        return load_workload(self.settings)
