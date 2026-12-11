"""Dashboard web server.

    .venv/bin/python -m dashboard            # http://127.0.0.1:8000

Binds to 127.0.0.1 only and has no authentication: anyone who can reach the
port can start crawls (which launch Chrome and make outbound requests from
this machine). Don't expose it on a shared network without adding auth.

API
  GET  /api/extensions                 analyzed + listed extensions, with summary
  GET  /api/extensions/{ext_id}        full result payload (computed on demand if runs exist)
  POST /api/analyze                    {"url": "...", "profile": "quick|standard",
                                        "category": "...", "force_new": false} -> job
  GET  /api/jobs                       all jobs this server session
  GET  /api/jobs/{job_id}              one job
  GET  /api/jobs/{job_id}/events       Server-Sent Events stream (replays history)
  GET  /api/prior-work                 comparison with Starov 2017 / Ex-Ray 2017 / Arcanum 2024
"""
from __future__ import annotations

import asyncio
import json
from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import HTMLResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field

from common.config import load_extensions, load_settings
from dashboard.jobs import PROFILES, JobManager
from dashboard.results import EXT_ID_RE, all_run_metas, analyze_extension, list_results, results_dir

STATIC = Path(__file__).parent / "static"
CATEGORIES = ["adblock", "shopping", "productivity", "privacy_vpn", "notes_capture", "groundtruth", "uncategorized"]

settings = load_settings()
manager = JobManager(settings)
app = FastAPI(title="Extension Network Footprint", docs_url="/api/docs", redoc_url=None)
app.mount("/static", StaticFiles(directory=STATIC), name="static")


class AnalyzeRequest(BaseModel):
    url: str = Field(..., max_length=500)
    profile: str = "quick"
    category: str | None = None
    force_new: bool = False


def _check_id(ext_id: str) -> str:
    if not EXT_ID_RE.fullmatch(ext_id):
        raise HTTPException(400, "invalid extension id")
    return ext_id


@app.get("/")
def index():
    # Version the JS/CSS URLs by modification time so browsers pick up a new dashboard
    # build instead of a cached one.
    html = (STATIC / "index.html").read_text()
    for name in ("app.js", "styles.css"):
        html = html.replace(f"/static/{name}\"", f"/static/{name}?v={int((STATIC / name).stat().st_mtime)}\"")
    return HTMLResponse(html, headers={"Cache-Control": "no-cache"})


@app.get("/api/config")
def config():
    return {"profiles": {k: v["label"] for k, v in PROFILES.items()}, "categories": CATEGORIES}


@app.get("/api/prior-work")
def prior_work():
    """The `make compare` table, computed from the current metrics CSVs."""
    from analysis.prior_work import CAVEATS, METRIC_LABELS, STUDIES, build
    try:
        df, ov = build(settings)
    except FileNotFoundError as e:
        raise HTTPException(404, f"No study metrics yet ({Path(e.filename).name}); run `make analyze` first.")
    df = df.where(df.notna(), None)
    rows = []
    for metric, label in METRIC_LABELS.items():
        sub = df[df["metric"] == metric]
        rows.append({"metric": metric, "label": label,
                     "values": dict(zip(sub["study"], sub["value"])), "notes": dict(zip(sub["study"], sub["note"]))})
    still = ov.groupby("ext_id")["still_leaks"].any()
    return {
        "studies": list(STUDIES.values()),
        "metrics": rows,
        "overlap": json.loads(ov.to_json(orient="records")),
        "still_leaking": int(still.sum()),
        "previously_flagged": int(len(still)),
        "caveats": CAVEATS,
    }


@app.get("/api/extensions")
def extensions():
    saved = {r["ext_id"]: r for r in list_results(settings)}
    run_counts: dict[str, dict] = {}
    for m in all_run_metas(settings):
        if m.get("ext_id") in (None, "baseline"):
            continue
        c = run_counts.setdefault(m["ext_id"], {"complete": 0, "other": 0, "name": m.get("ext_name"),
                                                "category": m.get("category")})
        c["complete" if m.get("status") == "complete" else "other"] += 1
    listed = {r["ext_id"]: r for r in load_extensions(settings)}
    out = []
    for ext_id in sorted(set(saved) | set(run_counts) | set(listed)):
        s, rc, row = saved.get(ext_id, {}), run_counts.get(ext_id, {}), listed.get(ext_id, {})
        job = manager.active_job_for(ext_id)
        out.append({
            "ext_id": ext_id,
            "name": s.get("name") or rc.get("name") or row.get("name") or ext_id,
            "category": s.get("category") or rc.get("category") or row.get("category"),
            "analyzed_at": s.get("analyzed_at"),
            "summary": s.get("summary"),
            "complete_runs": rc.get("complete", 0),
            "job": job.public() if job else None,
        })
    out.sort(key=lambda r: (r["job"] is None, r["analyzed_at"] is None, -(r["analyzed_at"] or 0)))
    return out


@app.get("/api/extensions/{ext_id}")
def extension(ext_id: str, refresh: bool = False):
    _check_id(ext_id)
    path = results_dir(settings) / f"{ext_id}.json"
    job = manager.active_job_for(ext_id)
    if path.exists() and not refresh:
        data = json.loads(path.read_text())
    else:
        data = analyze_extension(settings, ext_id)  # fast when runs are already parsed
    data["job"] = job.public() if job else None
    return data


@app.post("/api/analyze")
def analyze(req: AnalyzeRequest):
    if req.category and req.category not in CATEGORIES:
        raise HTTPException(400, f"category must be one of {CATEGORIES}")
    try:
        job = manager.submit(req.url, req.profile, req.category, req.force_new)
    except ValueError as e:
        raise HTTPException(400, str(e)) from e
    return job.public()


@app.get("/api/jobs")
def jobs():
    return [j.public() for j in sorted(manager.jobs.values(), key=lambda j: -j.created)]


@app.get("/api/jobs/{job_id}")
def job(job_id: str):
    j = manager.jobs.get(job_id)
    if not j:
        raise HTTPException(404, "no such job")
    return j.public() | {"event_log": j.events[-200:]}


@app.get("/api/jobs/{job_id}/events")
async def job_events(job_id: str, request: Request):
    j = manager.jobs.get(job_id)
    if not j:
        raise HTTPException(404, "no such job")
    last = request.headers.get("last-event-id")
    start = int(last) + 1 if last and last.isdigit() else 0

    async def stream():
        i = start
        idle = 0
        while True:
            if await request.is_disconnected():
                return
            events = j.events
            while i < len(events):
                e = events[i]
                yield f"id: {e['seq']}\nevent: {e['type']}\ndata: {json.dumps(e)}\n\n"
                i += 1
                idle = 0
            if j.status in ("done", "error") and i >= len(j.events):
                yield "event: end\ndata: {}\n\n"
                return
            idle += 1
            if idle % 30 == 0:  # keep proxies/browsers from timing out the stream
                yield ": ping\n\n"
            await asyncio.sleep(0.5)

    return StreamingResponse(stream(), media_type="text/event-stream",
                             headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"})
