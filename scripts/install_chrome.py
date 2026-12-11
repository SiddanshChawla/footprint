"""Download a pinned Chrome for Testing + matching chromedriver into browsers/.

Branded Google Chrome 137+ ignores --load-extension; Chrome for Testing does not.

Usage:
    .venv/bin/python scripts/install_chrome.py              # version from settings.yaml
    .venv/bin/python scripts/install_chrome.py --version 141.0.7390.54
"""
from __future__ import annotations

import argparse
import json
import platform
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import requests

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from common.config import load_settings, path_setting  # noqa: E402

CFT = "https://googlechromelabs.github.io/chrome-for-testing"


def cft_platform() -> str:
    system, machine = platform.system(), platform.machine().lower()
    if system == "Darwin":
        return "mac-arm64" if machine in ("arm64", "aarch64") else "mac-x64"
    if system == "Linux":
        return "linux64"
    if system == "Windows":
        return "win64"
    raise SystemExit(f"unsupported platform {system}/{machine}")


def resolve(version: str, plat: str) -> tuple[str, str, str]:
    """Return (version, chrome_zip_url, chromedriver_zip_url)."""
    if version[0].isdigit():
        data = requests.get(f"{CFT}/known-good-versions-with-downloads.json", timeout=60).json()
        entry = next((v for v in data["versions"] if v["version"] == version), None)
        if entry is None:
            raise SystemExit(f"version {version} not found in Chrome for Testing")
    else:
        data = requests.get(f"{CFT}/last-known-good-versions-with-downloads.json", timeout=60).json()
        entry = data["channels"][version.capitalize()]

    def url_for(kind: str) -> str:
        for d in entry["downloads"].get(kind, []):
            if d["platform"] == plat:
                return d["url"]
        raise SystemExit(f"no {kind} download for {plat} in {entry['version']}")

    return entry["version"], url_for("chrome"), url_for("chromedriver")


def download_and_unzip(url: str, dest: Path) -> None:
    with tempfile.NamedTemporaryFile(suffix=".zip", delete=False) as tmp:
        with requests.get(url, stream=True, timeout=120) as r:
            r.raise_for_status()
            for chunk in r.iter_content(1 << 20):
                tmp.write(chunk)
    # `unzip` keeps the symlinks and exec bits the macOS .app bundle needs.
    subprocess.run(["unzip", "-q", "-o", tmp.name, "-d", str(dest)], check=True)
    Path(tmp.name).unlink()


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--version", default=settings["chrome"]["version"])
    args = ap.parse_args()

    plat = cft_platform()
    version, chrome_url, driver_url = resolve(args.version, plat)
    base = path_setting(settings, "browsers") / version
    if base.exists():
        shutil.rmtree(base)
    base.mkdir(parents=True)

    print(f"Downloading Chrome for Testing {version} ({plat})")
    download_and_unzip(chrome_url, base)
    download_and_unzip(driver_url, base)

    if plat.startswith("mac"):
        chrome = base / f"chrome-{plat}" / "Google Chrome for Testing.app" / "Contents" / "MacOS" / "Google Chrome for Testing"
        subprocess.run(["xattr", "-cr", str(base)], check=False)
    elif plat == "linux64":
        chrome = base / "chrome-linux64" / "chrome"
    else:
        chrome = base / "chrome-win64" / "chrome.exe"
    driver = base / f"chromedriver-{plat}" / ("chromedriver.exe" if plat == "win64" else "chromedriver")

    for p in (chrome, driver):
        if not p.exists():
            raise SystemExit(f"expected binary missing: {p}")

    info = {"version": version, "platform": plat, "chrome": str(chrome), "chromedriver": str(driver)}
    (path_setting(settings, "browsers") / "chrome.json").write_text(json.dumps(info, indent=2))
    print(json.dumps(info, indent=2))
    print("Pin this version in config/settings.yaml (chrome.version) so the team crawls with the same build.")


if __name__ == "__main__":
    main()
