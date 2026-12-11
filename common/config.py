"""Settings loading and repo-relative path helpers."""
from __future__ import annotations

import csv
import json
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[1]
SETTINGS_PATH = ROOT / "config" / "settings.yaml"


def load_settings(path: Path | None = None) -> dict[str, Any]:
    with open(path or SETTINGS_PATH) as f:
        return yaml.safe_load(f)


def repo_path(p: str | Path) -> Path:
    """Resolve a settings path (relative to repo root, ~ allowed)."""
    p = Path(p).expanduser()
    return p if p.is_absolute() else ROOT / p


def path_setting(settings: dict, key: str) -> Path:
    return repo_path(settings["paths"][key])


def load_workload(settings: dict) -> list[dict]:
    with open(path_setting(settings, "workload")) as f:
        return yaml.safe_load(f)["pages"]


def load_extensions(settings: dict) -> list[dict]:
    """Rows of extensions.csv. Lines starting with # are comments."""
    path = path_setting(settings, "extensions_csv")
    with open(path, newline="") as f:
        lines = [ln for ln in f if ln.strip() and not ln.lstrip().startswith("#")]
    return [
        {k: (v or "").strip() for k, v in row.items()}
        for row in csv.DictReader(lines)
    ]


def load_chrome_install(settings: dict) -> dict:
    """Pinned Chrome for Testing install written by scripts/install_chrome.py."""
    info_path = path_setting(settings, "browsers") / "chrome.json"
    if not info_path.exists():
        raise SystemExit(
            f"{info_path} not found. Run: .venv/bin/python scripts/install_chrome.py"
        )
    return json.loads(info_path.read_text())
