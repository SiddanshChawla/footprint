"""Download CWS extensions as CRX, unpack them, and record manifest metadata.

For each row with source=cws:
  data/crx/<id>/<id>.crx            original package
  data/crx/<id>/unpacked/           loadable dir; manifest.json gets "key" so the
                                    unpacked copy keeps its real CWS extension ID
  data/crx/<id>/metadata.json       version, permissions, host permissions, ...

Usage:
    .venv/bin/python -m extensions.download              # all cws rows
    .venv/bin/python -m extensions.download --ids ID1 ID2 --force
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import io
import json
import shutil
import zipfile
from pathlib import Path

import requests

from common.config import load_chrome_install, load_extensions, load_settings, path_setting
from common.crx import parse_crx

UPDATE_URL = (
    "https://clients2.google.com/service/update2/crx"
    "?response=redirect&acceptformat=crx3&prodversion={prodversion}&x=id%3D{ext_id}%26uc"
)


def _localize(value: str, unpacked: Path, manifest: dict) -> str:
    """Resolve __MSG_name__ strings from _locales/<default_locale>/messages.json."""
    if not (isinstance(value, str) and value.startswith("__MSG_")):
        return value
    key = value[len("__MSG_") : -2].lower()
    locale = manifest.get("default_locale", "en")
    msgs_path = unpacked / "_locales" / locale / "messages.json"
    if not msgs_path.exists():
        return value
    msgs = {k.lower(): v for k, v in json.loads(msgs_path.read_text(encoding="utf-8-sig")).items()}
    return msgs.get(key, {}).get("message", value)


def manifest_metadata(manifest: dict, unpacked: Path) -> dict:
    cs = manifest.get("content_scripts", [])
    bg = manifest.get("background", {})
    return {
        "name": _localize(manifest.get("name", ""), unpacked, manifest),
        "version": manifest.get("version"),
        "manifest_version": manifest.get("manifest_version"),
        "permissions": manifest.get("permissions", []),
        "optional_permissions": manifest.get("optional_permissions", []),
        "host_permissions": manifest.get("host_permissions", []),
        "content_script_matches": sorted({m for c in cs for m in c.get("matches", [])}),
        "background_service_worker": bg.get("service_worker"),
        "externally_connectable": manifest.get("externally_connectable"),
        "update_url": manifest.get("update_url"),
    }


def download_one(ext_id: str, out_dir: Path, prodversion: str, force: bool) -> dict:
    ext_dir = out_dir / ext_id
    meta_path = ext_dir / "metadata.json"
    if meta_path.exists() and not force:
        return json.loads(meta_path.read_text())

    r = requests.get(UPDATE_URL.format(prodversion=prodversion, ext_id=ext_id), timeout=120)
    r.raise_for_status()
    data = r.content
    real_id, pubkey_b64, zip_bytes = parse_crx(data)
    if real_id != ext_id:
        raise ValueError(f"CRX key maps to {real_id}, expected {ext_id}")

    if ext_dir.exists():
        shutil.rmtree(ext_dir)
    unpacked = ext_dir / "unpacked"
    unpacked.mkdir(parents=True)
    (ext_dir / f"{ext_id}.crx").write_bytes(data)
    with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
        zf.extractall(unpacked)
    # Chrome refuses to load unpacked dirs containing "_metadata" (CWS signatures).
    shutil.rmtree(unpacked / "_metadata", ignore_errors=True)

    manifest_path = unpacked / "manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8-sig"))
    manifest["key"] = pubkey_b64
    manifest_path.write_text(json.dumps(manifest, indent=2, ensure_ascii=False), encoding="utf-8")

    meta = {
        "ext_id": ext_id,
        "crx_sha256": hashlib.sha256(data).hexdigest(),
        "downloaded_at": dt.datetime.now(dt.timezone.utc).isoformat(),
        "prodversion": prodversion,
        **manifest_metadata(manifest, unpacked),
    }
    meta_path.write_text(json.dumps(meta, indent=2, ensure_ascii=False))
    return meta


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--ids", nargs="*", help="only these extension IDs")
    ap.add_argument("--force", action="store_true", help="re-download even if present")
    args = ap.parse_args()

    prodversion = load_chrome_install(settings)["version"]
    out_dir = path_setting(settings, "crx")
    rows = [r for r in load_extensions(settings) if r["source"] == "cws"]
    if args.ids:
        rows = [r for r in rows if r["ext_id"] in set(args.ids)]

    failures = 0
    for row in rows:
        try:
            meta = download_one(row["ext_id"], out_dir, prodversion, args.force)
            flag = "" if meta["manifest_version"] == 3 else "  [not MV3]"
            print(f"ok   {row['ext_id']}  {meta['name']} v{meta['version']}{flag}")
        except Exception as e:  # keep going; report at the end
            failures += 1
            print(f"FAIL {row['ext_id']}  {row['name']}: {e}")
    print(f"{len(rows) - failures}/{len(rows)} downloaded to {out_dir}")


if __name__ == "__main__":
    main()
