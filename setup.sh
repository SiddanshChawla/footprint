#!/usr/bin/env bash
# One-time Footprint setup. Safe to re-run.
#   ./setup.sh                          uses python3.12 from PATH
#   PYTHON=/path/to/python3.12 ./setup.sh
set -euo pipefail
cd "$(dirname "$0")"

PYTHON="${PYTHON:-python3.12}"

echo "== preflight"
command -v "$PYTHON" >/dev/null || { echo "Need Python 3.12 (set PYTHON=/path/to/python3.12)"; exit 1; }
"$PYTHON" -c 'import sys; sys.exit(0 if sys.version_info[:2] == (3, 12) else 1)' \
  || { echo "$PYTHON is $("$PYTHON" --version 2>&1); Footprint needs Python 3.12"; exit 1; }
command -v unzip >/dev/null || { echo "Need 'unzip' (used to unpack CRX files)"; exit 1; }
case "$(uname -s)" in Darwin|Linux) ;; *) echo "Only macOS and Linux are supported"; exit 1;; esac

echo "== main venv (.venv)"
[ -d .venv ] || "$PYTHON" -m venv .venv
.venv/bin/pip install -q --upgrade pip
.venv/bin/pip install -q -r requirements.txt

echo "== mitmproxy venv (.venv-mitm)"
[ -d .venv-mitm ] || "$PYTHON" -m venv .venv-mitm
.venv-mitm/bin/pip install -q --upgrade pip
.venv-mitm/bin/pip install -q -r requirements-mitm.txt

echo "== Chrome for Testing (pinned in config/settings.yaml)"
[ -f browsers/chrome.json ] || .venv/bin/python scripts/install_chrome.py

echo "== mitmproxy CA, test-site cert, tracker lists"
.venv/bin/python - <<'EOF'
from common.config import load_settings, path_setting
from common.certs import ensure_testsite_cert
from proxy.runner import ensure_mitm_ca
s = load_settings()
print("mitm CA:", ensure_mitm_ca(s, path_setting(s, "data_raw") / "_mitm_ca_init"))
print("test-site cert:", ensure_testsite_cert(path_setting(s, "certs"), s["testsite"]["domain"])[0])
EOF
.venv/bin/python -m analysis.trackers

echo "== ground-truth extension IDs"
.venv/bin/python scripts/gt_keys.py

echo "Done. Next: make download && make smoke"
