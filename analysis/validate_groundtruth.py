"""Measure attribution accuracy on the ground-truth extensions.

Truth: every request to gt.<testsite> carries src=<kind>; the expected label
follows from the kind. The test server's own receipts (testsite.jsonl) give the
count of requests that actually happened, so capture completeness is reported too.

For each layer (netlog, cdp, diff, combined label) reports:
  recall     share of GT requests the layer attributes to the extension
  precision  share of the layer's extension-attributed requests that are GT requests
  label_acc  (combined only) share of GT requests with the exact expected sublabel

Usage: .venv/bin/python -m analysis.validate_groundtruth
"""
from __future__ import annotations

import json
import re
from urllib.parse import parse_qs, urlsplit

import pandas as pd

from analysis.lzstring import decompress_from_uri
from common.config import load_settings, path_setting

EXPECTED = {
    "sw-install": "ext-background", "sw-alarm": "ext-background", "sw-tab": "ext-background",
    "http-tab": "ext-background", "cs": "ext-content-script", "cs-form": "ext-content-script",
    "cs-key": "ext-content-script", "inj": "ext-injected",
}
# Leak-detector ground truth: which (src, field, transport encoding) each GT request must produce.
EXPECTED_LEAKS = {
    "cs-form": ("base64", "typed form values, base64 body"),
    "cs-key": ("lzstring", "partial keystrokes, LZString in URL"),
    "sw-tab": ("raw", "visited URL (canary) in JSON body"),
    "cs": ("raw", "page URL/title in query string"),
}


def src_of(url) -> str | None:
    if not isinstance(url, str):
        return None
    return parse_qs(urlsplit(url).query).get("src", [None])[0]


def _partial_has_prefix(url: str) -> bool:
    """Ground truth for cs-key beacons: decode the LZString payload (decoder is
    checked against the real lz-string library) and look for cns + 8 hex."""
    d = parse_qs(urlsplit(url).query, keep_blank_values=True).get("d", [""])[0]
    text = decompress_from_uri(d) or ""
    return re.search(r"cns[0-9a-f]{8}", text) is not None


def main() -> None:
    settings = load_settings()
    raw = path_setting(settings, "data_raw")
    proc = path_setting(settings, "data_processed")
    gt_host = f"gt.{settings['testsite']['domain']}"
    reqs = pd.read_parquet(proc / "requests.parquet")
    df = reqs[reqs["category"] == "groundtruth"].copy()
    if df.empty:
        raise SystemExit("no groundtruth runs found; run: python -m crawler.run_crawl --category groundtruth")

    df["is_gt"] = (df["fqdn"] == gt_host) & (df["method"] != "OPTIONS")
    df["src"] = df["url"].map(lambda u: src_of(u) if isinstance(u, str) else None)
    df["expected"] = df["src"].map(EXPECTED)
    df["layer_label"] = df["label"].str.startswith("ext-")
    df["layer_final"] = df["label_final"].str.match(r"ext-|diff-only")

    rows = []
    for (ext, mode), g in df.groupby(["ext_id", "mode"]):
        truth = g[g["is_gt"]]
        # Server-side receipts for completeness (excludes CORS preflights).
        served = 0
        for run_id in g["run_id"].unique():
            p = raw / run_id / "testsite.jsonl"
            if p.exists():
                served += sum(1 for ln in open(p) if (r := json.loads(ln))["host"] == gt_host and r["method"] != "OPTIONS")
        for layer in ("layer_netlog", "layer_cdp", "layer_activity", "layer_diff", "layer_label", "layer_final"):
            if layer not in g:
                continue
            flagged = g[g[layer].astype(bool)]
            rows.append({
                "ext_id": ext, "mode": mode, "layer": layer.removeprefix("layer_"),
                "gt_requests_seen": len(truth), "gt_requests_served": served,
                "recall": truth[layer].astype(bool).mean() if len(truth) else None,
                "precision": flagged["is_gt"].mean() if len(flagged) else None,
                "label_acc": (truth["label"] == truth["expected"]).mean() if layer == "layer_label" and len(truth) else None,
            })
    out = pd.DataFrame(rows)
    out.to_csv(proc / "groundtruth_validation.csv", index=False)
    print(out.to_string(index=False, float_format=lambda x: f"{x:.2f}"))

    print("\nGT requests by src -> assigned label:")
    t = df[df["is_gt"]]
    print(t.groupby(["mode", "src", "expected", "label"]).size().rename("n").reset_index().to_string(index=False))

    # Leak detector: GT requests that carry data must produce a hit with the expected encoding.
    leaks_path = proc / "leaks.parquet"
    if not leaks_path.exists():
        print("\n(no leaks.parquet; run python -m analysis.leaks for leak-detector validation)")
        return
    leaks = pd.read_parquet(leaks_path)
    leaks = leaks[leaks["dest_fqdn"] == gt_host]
    leaks["src"] = leaks["url"].map(src_of)
    lrows = []
    for src, (enc, what) in EXPECTED_LEAKS.items():
        reqs_src = t[t["src"] == src]
        if src == "cs-key":
            # Short partials ("Jordan c") can't contain a canary prefix; only score
            # keystroke beacons whose payload actually includes >= 8 canary hex chars.
            reqs_src = reqs_src[reqs_src["url"].map(_partial_has_prefix)]
        if reqs_src.empty:
            continue
        hits = leaks[leaks["src"] == src]
        enc_hits = hits[hits["transport_encoding"].str.startswith(enc)]
        # Requests are identified by (run, url): the GT pages fire distinct URLs.
        detected = set(zip(enc_hits["run_id"], enc_hits["url"]))
        n_detected = sum((r, u[:500]) in detected for r, u in zip(reqs_src["run_id"], reqs_src["url"]))
        lrows.append({
            "src": src, "what": what, "expected_encoding": enc, "requests": len(reqs_src),
            "detected": n_detected, "recall": n_detected / len(reqs_src),
            "fields_found": ",".join(sorted(enc_hits["field"].unique())),
        })
    lv = pd.DataFrame(lrows)
    lv.to_csv(proc / "groundtruth_leak_validation.csv", index=False)
    print("\nLeak detector on GT requests:")
    print(lv.to_string(index=False, float_format=lambda x: f"{x:.2f}"))


if __name__ == "__main__":
    main()
