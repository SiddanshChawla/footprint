"""Synthetic identifiers ("canaries") seeded into test pages and form fields.

Each (run, page) pair gets a unique token so any hit in outbound traffic can
be traced back to the exact run and page it came from.
"""
from __future__ import annotations

import hashlib


def make_canary(run_id: str, page_name: str) -> str:
    digest = hashlib.sha256(f"{run_id}|{page_name}".encode()).hexdigest()
    return "cns" + digest[:16]


def persona(canary: str, testsite: str) -> dict[str, str]:
    """Form values derived from a canary. Every value is unique per canary."""
    digits = str(int(canary[3:], 16))[-7:].rjust(7, "0")
    return {
        "fullname": f"Jordan {canary}",
        "email": f"{canary}@{testsite}",
        "phone": f"404{digits}",
        "address": f"{digits[:3]} {canary} Street",
        "username": f"user_{canary}",
        "password": f"Pw-{canary}!",
        "search": f"{canary} wireless headphones",
        "comment": f"Note {canary}",
    }


def needle_variants(values: dict[str, str]) -> list[tuple[str, str, str]]:
    """(field, encoding, needle) triples to search for in outbound traffic.

    Includes raw values (lowercased; searching is done on lowercased text)
    and common hashes, since trackers often hash emails/identifiers.
    """
    out: list[tuple[str, str, str]] = []
    for field, value in values.items():
        v = value.lower()
        out.append((field, "raw", v))
        for algo in ("md5", "sha1", "sha256"):
            out.append((field, algo, hashlib.new(algo, value.encode()).hexdigest()))
            if v != value:
                out.append((field, f"{algo}-lower", hashlib.new(algo, v.encode()).hexdigest()))
    return out
