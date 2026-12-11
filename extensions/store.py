"""Chrome Web Store listing details for each study extension.

The CRX only has the manifest; selection criteria (Section 8 of PLAN.md) and
the privacy-disclosure comparison (RQ6) need the store listing: user count,
rating, developer and their website/email, last update, and the "privacy
practices" disclosure (data types handled + the developer's declarations).
The listing is plain server-rendered HTML, so this parses its text.

Writes data/crx/<id>/store.json per extension and extensions/store_metadata.csv
(small, committed) for the whole list.

Usage:
    .venv/bin/python -m extensions.store              # all cws rows, skip ones fetched in the last 7 days
    .venv/bin/python -m extensions.store --ids ID ... --force
"""
from __future__ import annotations

import argparse
import datetime as dt
import html
import json
import re
import time
from pathlib import Path

import pandas as pd
import requests

from common.config import load_extensions, load_settings, path_setting

LISTING_URL = "https://chromewebstore.google.com/detail/{ext_id}?hl=en"
HEADERS = {
    "User-Agent": "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/154.0 Safari/537.36",
    "Accept-Language": "en-US,en;q=0.9",
}
MAX_AGE_DAYS = 7
CSV_PATH = Path(__file__).resolve().parent / "store_metadata.csv"


def _text(page: str) -> str:
    """Visible text, one element per line."""
    t = re.sub(r"<script.*?</script>|<style.*?</style>", "", page, flags=re.S)
    t = html.unescape(re.sub(r"<[^>]+>", "\n", t))
    return re.sub(r"[ \t]*\n\s*", "\n", t)


def _after(text: str, label: str) -> str | None:
    m = re.search(rf"\n{re.escape(label)}\n([^\n]+)", text)
    return m.group(1).strip() if m else None


def _number(s: str | None) -> float | None:
    """'12,000,000' -> 12e6, '179.6K' -> 179600."""
    if not s:
        return None
    m = re.match(r"([\d.,]+)\s*([KMB]?)", s.strip())
    if not m:
        return None
    n = float(m.group(1).replace(",", ""))
    return n * {"": 1, "K": 1e3, "M": 1e6, "B": 1e9}[m.group(2)]


def parse_listing(page: str) -> dict:
    t = _text(page)
    out: dict = {}
    m = re.search(r"\n([\d,]+\+?) users?\n", t)
    out["users"] = int(_number(m.group(1))) if m else None
    m = re.search(r"\n(\d(?:\.\d)?)\n\(\n([\d.,]+[KMB]?) ratings?\n\)", t)
    out["rating"] = float(m.group(1)) if m else None
    out["rating_count"] = int(_number(m.group(2))) if m else 0
    out["store_category"] = (re.search(r"\nExtension\n([^\n]+)\n[\d,]+\+? users?", t) or [None, None])[1]
    out["store_version"] = _after(t, "Version")
    out["updated"] = _after(t, "Updated")
    out["developer"] = _after(t, "Developer")
    m = re.search(r"\nEmail\n([^\n@\s]+@[^\n\s]+)", t)
    out["developer_email"] = m.group(1) if m else None
    m = re.search(r'<a\b[^>]*?href="([^"]+)"[^>]*>(?:(?!</a>).){0,1500}?\sWebsite</a>', page, flags=re.S)
    out["developer_website"] = html.unescape(m.group(1)) if m else None
    m = re.search(r'<a\b[^>]*?href="([^"]+)"[^>]*>\s*privacy policy\s*</a>', page, flags=re.S | re.I)
    out["privacy_policy"] = html.unescape(m.group(1)) if m else None
    m = re.search(r'<a\b[^>]*?href="([^"]+)"[^>]*>\s*support site\s*</a>', page, flags=re.S | re.I)
    out["support_url"] = html.unescape(m.group(1)) if m else None
    out["trader"] = "Non-trader" not in t if "trader" in t.lower() else None
    out["featured"] = "\nFeatured\n" in t
    out["good_publisher_record"] = "has a good record with no history of violations" in t

    # Privacy practices. "handles the following:" lists data types; developers that
    # collect nothing say so instead.
    m = re.search(r"handles the following:\n(.*?)\nSee details", t, flags=re.S)
    out["data_handled"] = [x.strip() for x in m.group(1).split("\n") if x.strip()] if m else []
    out["declares_no_collection"] = bool(re.search(r"will not collect or use your data", t))
    m = re.search(r"declares that your data is\n(.*?)\n(?:Support|You might also like|Related)", t, flags=re.S)
    if m:
        block = " ".join(m.group(1).split())
        out["declarations"] = [d.strip() for d in re.split(r"(?=\b(?:Not being|Being)\b)", block) if d.strip()]
    else:
        out["declarations"] = []
    out["privacy_disclosed"] = bool(out["data_handled"] or out["declares_no_collection"] or out["declarations"])
    return out


def fetch_store_meta(ext_id: str, out_dir: Path, force: bool = False) -> dict:
    path = out_dir / ext_id / "store.json"
    if path.exists() and not force:
        meta = json.loads(path.read_text())
        age = dt.datetime.now(dt.timezone.utc) - dt.datetime.fromisoformat(meta["fetched_at"])
        if age.days < MAX_AGE_DAYS:
            return meta
    r = requests.get(LISTING_URL.format(ext_id=ext_id), headers=HEADERS, timeout=60)
    r.raise_for_status()
    meta = {"ext_id": ext_id, "fetched_at": dt.datetime.now(dt.timezone.utc).isoformat(),
            "listing_url": LISTING_URL.format(ext_id=ext_id).split("?")[0], **parse_listing(r.text)}
    if meta["users"] is None and meta["developer"] is None:
        raise ValueError("listing not found or not parseable (removed from the store?)")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(meta, indent=2, ensure_ascii=False))
    return meta


def write_csv(rows: list[dict], names: dict[str, str], categories: dict[str, str]) -> Path:
    df = pd.DataFrame(rows)
    df.insert(1, "name", df["ext_id"].map(names))
    df.insert(2, "category", df["ext_id"].map(categories))
    for c in ("data_handled", "declarations"):
        df[c] = df[c].apply(lambda v: "; ".join(v) if isinstance(v, list) else v)
    df.sort_values(["category", "users"], ascending=[True, False]).to_csv(CSV_PATH, index=False)
    return CSV_PATH


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids", nargs="*", help="only these extension IDs")
    ap.add_argument("--force", action="store_true", help="re-fetch even if fetched recently")
    args = ap.parse_args()

    out_dir = path_setting(settings, "crx")
    rows_all = [r for r in load_extensions(settings) if r["source"] == "cws"]
    rows = [r for r in rows_all if not args.ids or r["ext_id"] in set(args.ids)]
    failures = 0
    for row in rows:
        try:
            m = fetch_store_meta(row["ext_id"], out_dir, args.force)
            users = f"{m['users']:,}" if m["users"] else "?"
            print(f"ok   {row['ext_id']}  {row['name'][:30]:<30} {users:>12} users  "
                  f"rating {m['rating'] or '-'}  privacy: {len(m['data_handled'])} data types")
        except Exception as e:  # keep going; report at the end
            failures += 1
            print(f"FAIL {row['ext_id']}  {row['name']}: {e}")
        time.sleep(0.5)  # be polite to the store
    collected = [json.loads(p.read_text()) for r in rows_all if (p := out_dir / r["ext_id"] / "store.json").exists()]
    if collected:
        csv = write_csv(collected, {r["ext_id"]: r["name"] for r in rows_all},
                        {r["ext_id"]: r["category"] for r in rows_all})
        print(f"{len(rows) - failures}/{len(rows)} fetched; {len(collected)} rows in {csv}")


if __name__ == "__main__":
    main()
