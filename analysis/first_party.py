"""First-party vs third-party destinations (PLAN.md Section 5).

An extension's first-party domains are the developer's own: the eTLD+1s of
the CWS listing's developer website, contact email, privacy policy and
support site (extensions/store.py), plus the manifest's homepage_url. Code
hosting and free-mail domains (github.io, gmail.com, ...) are skipped since
they say nothing about who receives the data. A destination is first-party
if its eTLD+1 is one of those domains, or if DuckDuckGo's entity map says the
same company owns it (e.g. Honey: joinhoney.com and paypal.com are both PayPal).

Usage: first_party_info(ext_id, settings) -> {"domains": [...], "orgs": [...]}
       add_party(df, settings)  adds a "party" column ("first" / "third")
"""
from __future__ import annotations

import json
from functools import lru_cache

import pandas as pd

from analysis.attribute import add_trackers
from analysis.domains import etld1, host_of
from common.config import load_settings, path_setting

# Shared platforms: a developer's page or mailbox there isn't the developer's own server.
SHARED = {
    "github.com", "github.io", "gitlab.com", "gitlab.io", "bitbucket.org", "google.com", "chromewebstore.google.com",
    "googleusercontent.com", "notion.site", "wordpress.com", "blogspot.com", "medium.com", "substack.com",
    "wixsite.com", "carrd.co", "linktr.ee", "discord.gg", "discord.com", "reddit.com", "twitter.com", "x.com",
    "facebook.com", "instagram.com", "youtube.com", "t.me", "telegram.org", "patreon.com", "ko-fi.com",
    "buymeacoffee.com", "paypal.me", "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com",
    "yahoo.com", "icloud.com", "me.com", "proton.me", "protonmail.com", "aol.com", "mail.ru", "yandex.ru",
    "qq.com", "163.com", "gmx.com", "zoho.com", "tutanota.com", "freshdesk.com", "zendesk.com", "helpscoutdocs.com",
    "typeform.com", "forms.gle", "termly.io", "iubenda.com", "app.termly.io", "fastmail.com", "fastmail.net",
    "fastmail.fm", "pm.me", "hey.com", "mail.com", "yandex.com",
}
# Google's own extensions legitimately use google.com.
GOOGLE_DEVELOPERS = ("Google LLC", "Google Inc", "Google")


def _manifest_homepage(settings: dict, ext_id: str) -> str | None:
    p = path_setting(settings, "crx") / ext_id / "unpacked" / "manifest.json"
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8-sig")).get("homepage_url")
    except (OSError, json.JSONDecodeError):
        return None


@lru_cache(maxsize=512)
def _info(ext_id: str, crx_dir: str) -> tuple[tuple[str, ...], tuple[str, ...]]:
    settings = load_settings()
    store_p = path_setting(settings, "crx") / ext_id / "store.json"
    store = json.loads(store_p.read_text()) if store_p.exists() else {}
    urls = [store.get(k) for k in ("developer_website", "privacy_policy", "support_url")]
    urls.append(_manifest_homepage(settings, ext_id))
    hosts = [host_of(u) for u in urls if u]
    email = store.get("developer_email") or ""
    if "@" in email:
        hosts.append(email.rsplit("@", 1)[1].lower())
    google_dev = any(str(store.get("developer") or "").startswith(g) for g in GOOGLE_DEVELOPERS)
    domains = {d for d in (etld1(h) for h in hosts if h) if d and (d not in SHARED or (google_dev and d == "google.com"))}
    probe = pd.DataFrame({"fqdn": sorted(domains)})
    orgs = set(add_trackers(probe)["org"].dropna()) if len(probe) else set()
    # Only trust an entity-map owner that is the developer itself: DuckDuckGo sometimes maps a
    # developer's domain to its helpdesk/CDN vendor (AdBlock -> Freshworks), which would make all
    # of that vendor's domains "first-party".
    dev = str(store.get("developer") or "").lower()
    orgs = {o for o in orgs if dev and o.lower().split()[0] in dev}
    return tuple(sorted(domains)), tuple(sorted(orgs))


def first_party_info(ext_id: str, settings: dict) -> dict:
    domains, orgs = _info(ext_id, str(path_setting(settings, "crx")))
    return {"domains": list(domains), "orgs": list(orgs)}


def add_party(df: pd.DataFrame, settings: dict) -> pd.DataFrame:
    """Adds "party": "first" if the request's eTLD+1 or owning org belongs to the extension's
    developer, else "third". Needs ext_id, etld1, org columns (org from add_trackers)."""
    if df.empty:
        return df.assign(party=pd.Series(dtype=object))
    party = pd.Series("third", index=df.index, dtype=object)
    for ext_id, idx in df.groupby("ext_id").groups.items():
        info = first_party_info(ext_id, settings)
        sub = df.loc[idx]
        first = sub["etld1"].isin(info["domains"])
        if info["orgs"] and "org" in sub:
            first |= sub["org"].isin(info["orgs"])
        party.loc[idx] = first.map({True: "first", False: "third"})
    return df.assign(party=party)
