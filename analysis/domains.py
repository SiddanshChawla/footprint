"""Hostname helpers (eTLD+1 via the Public Suffix List)."""
from __future__ import annotations

from functools import lru_cache
from urllib.parse import urlsplit

import tldextract

from common.config import load_settings, path_setting

_extract = tldextract.TLDExtract(
    cache_dir=str(path_setting(load_settings(), "lists") / "tldextract"),
    include_psl_private_domains=False,
)


def host_of(url) -> str | None:
    if not isinstance(url, str) or not url:
        return None
    try:
        return (urlsplit(url).hostname or "").lower() or None
    except ValueError:
        return None


@lru_cache(maxsize=100_000)
def etld1(host) -> str | None:
    if not isinstance(host, str) or not host:
        return None
    # Falls back to the host itself for IPs, .test, and other non-PSL names.
    return _extract(host).top_domain_under_public_suffix or host


def parent_domains(host: str) -> list[str]:
    """a.b.example.com -> [a.b.example.com, b.example.com, example.com]."""
    parts = host.split(".")
    return [".".join(parts[i:]) for i in range(len(parts) - 1)]
