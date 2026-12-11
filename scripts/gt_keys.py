"""Give each ground-truth extension a fixed "key" so it loads with a stable ID.

Without a key, Chrome derives an unpacked extension's ID from its absolute
path, which differs per machine. Prints the IDs to put in extensions.csv.
Idempotent: existing keys are kept.
"""
from __future__ import annotations

import base64
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from common.crx import extension_id_from_pubkey  # noqa: E402

GT_DIR = ROOT / "testpages" / "groundtruth"


def main() -> None:
    for manifest_path in sorted(GT_DIR.glob("*/manifest.json")):
        manifest = json.loads(manifest_path.read_text())
        if "key" not in manifest:
            # Only the public half is needed; the private key is discarded.
            key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
            der = key.public_key().public_bytes(
                serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
            )
            manifest["key"] = base64.b64encode(der).decode()
            manifest_path.write_text(json.dumps(manifest, indent=2) + "\n")
        ext_id = extension_id_from_pubkey(base64.b64decode(manifest["key"]))
        print(f"{ext_id}  {manifest_path.parent.relative_to(ROOT)}")


if __name__ == "__main__":
    main()
