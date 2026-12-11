"""Historical comparison (RQ6) with Starov & Nikiforakis (WWW 2017), Ex-Ray
(ACSAC 2017), and Arcanum (USENIX Security 2024).

Prior figures are transcribed from the papers (section/table in `source`);
ours are computed from data/processed/metrics/ and extensions/store_metadata.csv.
The studies differ in sample (ecosystem-wide vs. our top-by-users-per-category
set), Manifest version, and detection method, so compare trends, not exact rates.

Writes:
  data/processed/metrics/prior_work_comparison.csv  one row per metric x study
  data/processed/metrics/prior_work_overlap.csv     extensions flagged before that we measured

Usage: .venv/bin/python -m analysis.prior_work      (make compare)
"""
from __future__ import annotations

import json

import pandas as pd

from analysis.leaks import PAGE_SIDE_HOSTS
from common.config import load_settings, path_setting

STUDIES = {
    "starov2017": "Starov & Nikiforakis, WWW 2017",
    "exray2017": "Ex-Ray (Weissbacher et al.), ACSAC 2017",
    "arcanum2024": "Arcanum (Xie et al.), USENIX Security 2024",
    "footprint2026": "Footprint (this study), 2026",
}

# (metric, study, value, note/source). "n/r" = not reported.
PRIOR = [
    ("sample", "starov2017", "10,000", "10,000 most popular Chrome extensions (Sec. 2)"),
    ("sample", "exray2017", "10,691", "all Chrome store extensions with >1,000 installs (Abstract, Sec. 4)"),
    ("sample", "arcanum2024", "113,099", "all functional Chrome Web Store extensions (Table 4); 58.89% MV3 in 2023 (Sec. 2.3)"),
    ("manifest", "starov2017", "MV2", "predates MV3"),
    ("manifest", "exray2017", "MV2", "predates MV3"),
    ("manifest", "arcanum2024", "MV2 + MV3", "Chromium build that runs both (Sec. 4.1)"),
    ("method", "starov2017", "dynamic; mitmproxy; 780 URLs on top-50 Alexa sites + form submits; decode-and-search (URL, base64, gzip, JSON)", "Sec. 2"),
    ("method", "exray2017", "network-traffic volume vs. amount of history (regression) + manual triage; URL honeypot", "Sec. 2-3"),
    ("method", "arcanum2024", "dynamic taint tracking in Chromium on 7 sensitive sites; no user interaction", "Abstract, Sec. 4.1, 5"),
    ("history_leak", "starov2017", "618 (6.3%)", "browsing/search history to third parties; 245 accidental, 188 intentional, 185 both (Sec. 3.1)"),
    ("history_leak", "exray2017", "184 (1.7%) confirmed; 212 (2.0%) flagged", "Sec. 4 (counts; % of 10,691 computed by us)"),
    ("history_leak", "arcanum2024", "3,028 (2.68%) any sensitive data; URL-level is most common (51.2% of flagged)", "Table 4, Sec. 4.4"),
    ("search_leak", "starov2017", "included in the 618", "history and search reported together (Sec. 3.1)"),
    ("search_leak", "exray2017", "n/r", ""),
    ("search_leak", "arcanum2024", "n/r", ""),
    ("form_or_content_leak", "starov2017", "4 (0.04%) form data", "Sec. 3.1 (count; % of 10,000 computed by us)"),
    ("form_or_content_leak", "exray2017", "n/r", ""),
    ("form_or_content_leak", "arcanum2024", "202 (0.18%) page content", "Sec. 4.5 (count; % of 113,099 computed by us)"),
    ("plaintext_leak", "starov2017", "n/r", ""),
    ("plaintext_leak", "exray2017", "n/r", ""),
    ("plaintext_leak", "arcanum2024", "65 (0.06%) over HTTP", "Sec. 4.7 (count; % of 113,099 computed by us)"),
    ("top_destinations", "starov2017", "google-analytics.com (1,700 ext.), google.com (936), googleapis.com (828), gstatic.com (823), doubleclick.net (818)", "all third-party calls, Table 1"),
    ("top_destinations", "exray2017", "n/r", ""),
    ("top_destinations", "arcanum2024", "n/r", ""),
    ("disclosure", "starov2017", "only 10% of leaking extensions mention a privacy policy in their store description", "Sec. 3.1"),
    ("disclosure", "exray2017", "n/r", ""),
    ("disclosure", "arcanum2024", "52.01% of flagged extensions had no privacy policy; 11.39% of content collectors with one didn't list website content", "Sec. 4.8 (store data, Oct 2023)"),
    ("shopping", "starov2017", "20.7% accidental / 21.0% intentional leakage (highest category)", "Table 2"),
    ("shopping", "exray2017", "n/r", ""),
    ("shopping", "arcanum2024", "n/r", "but 4 of the top 10 flagged by users are shopping tools (Table 5)"),
]

# Extensions in our set that a prior study named, with what it reported.
FLAGGED_BEFORE = [
    ("bmnlcjabgnpnenekpadlanbbkooimhnj", "starov2017", "Table 4: leaks history via HTTP Referer (1 party)"),
    ("bmnlcjabgnpnenekpadlanbbkooimhnj", "arcanum2024", "Table 5 #1: URL, timestamp via fetch/storage"),
    ("eofcbnmajmjmplflapaojjnihcjkigck", "starov2017", "Table 4: leaks history via HTTP Referer (1 party)"),
    ("eofcbnmajmjmplflapaojjnihcjkigck", "arcanum2024", "Table 5 #3: URL via XMLHttpRequest, encoded"),
    ("gomekmidlodglbbmalcneegieacbdmki", "starov2017", "Table 4: leaks history via HTTP Referer (1 party)"),
    ("chhjbpecpncaggjpdakmflnfcopglcmi", "starov2017", "Table 4 (as Ebates Cash Back, renamed Rakuten in 2019): Referer leak to 2 parties"),
    ("nenlahapcbofgnanklpelkaejcehkggg", "arcanum2024", "Table 5 #4: URL, title, device via fetch/XHR/storage/DOM"),
    ("bihmplhobchoageeokmgbdihknkjbknd", "arcanum2024", "Table 5 #5: URL, country (storage)"),
    ("gkojfkhlekighikafcpjkiklfbnlmeio", "arcanum2024", "Table 5 #7: URL via XMLHttpRequest/storage"),
    ("iidnbdjijdkbmajdffnidomddglmieko", "arcanum2024", "Table 5 #10: device info, encoded"),
]

METRIC_LABELS = {
    "sample": "Extensions studied", "manifest": "Manifest version", "method": "Detection method",
    "history_leak": "History / visited-page leak", "search_leak": "Search-query leak",
    "form_or_content_leak": "Form / page-content leak", "plaintext_leak": "Leak over plain HTTP",
    "top_destinations": "Top destinations", "disclosure": "Privacy disclosure", "shopping": "Shopping extensions",
}

CAVEATS = [
    "Prior studies sampled the whole store, where most extensions are small; we picked the most-installed "
    "extensions in data-hungry categories and some with a public privacy record, so our leak rate is not "
    "comparable as a trend.",
    "Each study defines a leak differently: Starov counts history sent to third parties (other eTLD+1), Arcanum "
    "counts any sensitive data reaching a sink (incl. first party and local storage), Ex-Ray counts traffic that "
    "grows with history. Ours is closest to Starov's but includes first-party destinations, like Arcanum.",
    "\"Strict\" leaves out 6 extensions whose only leak destination is a service the visited test page itself uses "
    "(bbc-reporting-api.app, youtube.com); those hits are likely page traffic and should be checked by hand.",
    "Percentages marked \"computed by us\" are counts from the paper divided by its sample size.",
    "Proxy changes come from separate runs (`make enrich`): 1 proxied + 1 native session per VPN (Quick length for "
    "Hola, Touch and Urban VPN, full length for the other five), since the full crawl predates the proxy check.",
]

FIELD_NAMES = {"canary": "seeded page ID", "search": "search query", "comment": "typed comment",
               "keystroke-partial": "partial keystrokes"}
FORM_FIELDS = ("fullname", "email", "phone", "address", "username", "password", "comment", "keystroke")


def _pct(k: int, n: int) -> str:
    return f"{k} ({100 * k / n:.1f}%)" if n else "n/a"


def ours(metrics_dir, store_csv) -> tuple[list[tuple], pd.DataFrame]:
    pe = pd.read_csv(metrics_dir / "per_extension.csv")
    m = pe[pe["mode"] == "mitm"].copy()
    store_cols = ["data_handled", "declares_no_collection", "privacy_policy"]
    m_store = m.drop(columns=[c for c in store_cols if c in m.columns])  # make enrich may have added them
    n = len(m)
    fields = m["leak_fields"].fillna("")
    dests = m["leak_dest_hosts"].fillna("")
    leaked = m["leak_hits"].fillna(0) > 0
    strict = leaked & ~dests.apply(lambda s: set(s.split(",")) <= PAGE_SIDE_HOSTS)
    top = pd.read_csv(metrics_dir / "top_domains.csv").head(5)
    keep = ["ext_id", "data_handled", "declares_no_collection", "privacy_policy"]
    store = pd.read_csv(store_csv)[keep] if store_csv.exists() else pd.DataFrame(columns=keep)
    sl = m_store[strict].merge(store, on="ext_id", how="left")
    discloses = sl.get("data_handled", pd.Series(dtype=str)).fillna("").str.contains("Web history|Website content|User activity")
    no_collect = sl[sl.get("declares_no_collection", pd.Series(dtype=bool)).fillna(False).astype(bool)]["name"].tolist()
    has_policy = m_store.merge(store, on="ext_id", how="left").get("privacy_policy", pd.Series(dtype=str)).notna().sum()
    shop = m[m["category"] == "shopping"]
    rows = [
        ("sample", "footprint2026", f"{n}", "top extensions by users in 5 categories (incl. some with a public privacy record)"),
        ("manifest", "footprint2026", "MV3", "all verified MV3 by the downloader"),
        ("method", "footprint2026", "Chrome NetLog + DevTools + activity log attribution, mitmproxy content, baseline diff; 3 proxied + 1 native session; seeded identifiers on 10 pages incl. typed forms", "PLAN.md Sec. 3-6"),
        ("history_leak", "footprint2026", f"{_pct(int(strict.sum()), n)} strict; {_pct(int(fields.str.contains('canary').sum()), n)} incl. page-side destinations",
         "seeded page identifier (in URL/title/body) left the browser in extension traffic"),
        ("search_leak", "footprint2026", _pct(int(fields.str.contains("search").sum()), n), "seeded search query"),
        ("form_or_content_leak", "footprint2026", _pct(int(fields.str.contains("|".join(FORM_FIELDS)).sum()), n), "typed form values / keystrokes"),
        ("plaintext_leak", "footprint2026", _pct(int((m["leak_over_http"].fillna(0) > 0).sum()), n),
         f"{_pct(int((m['pct_plaintext'].fillna(0) > 0).sum()), n)} sent any extension traffic over HTTP"),
        ("top_destinations", "footprint2026", ", ".join(f"{r.etld1} ({r.n_extensions} ext.)" for r in top.itertuples()), "top_domains.csv"),
        ("disclosure", "footprint2026",
         f"{has_policy} of {n} link a privacy policy; {int(discloses.sum())} of {len(sl)} strict leakers disclose web history/content/activity"
         if store_csv.exists() else "n/a: no store data (run `make store`)",
         (("declares no data collection yet leaked: " + ", ".join(no_collect)) if no_collect else "no mismatch")
         if store_csv.exists() else ""),
        ("shopping", "footprint2026", f"{_pct(int(strict[m['category'] == 'shopping'].sum()), len(shop))} of shopping extensions leaked (strict)", "highest category, as in 2017"),
    ]
    return rows, m


def overlap(m: pd.DataFrame, settings: dict) -> pd.DataFrame:
    dash = path_setting(settings, "data_processed") / "dashboard"
    rows = []
    for ext_id, study, prior in FLAGGED_BEFORE:
        r = m[m["ext_id"] == ext_id]
        r = r.iloc[0] if len(r) else None
        proxy = None
        if r is not None and "proxy_changed" in r and pd.notna(r["proxy_changed"]):
            # from per_extension.csv (make analyze, or make enrich with local runs)
            if bool(r["proxy_changed"]):
                n = int(r["proxy_bypass_requests"] or 0)
                proxy = (f"changes Chrome's proxy ({n} requests rerouted)" if n
                         else "changes Chrome's proxy (no requests rerouted)")
        elif (p := dash / f"{ext_id}.json").exists():
            s = (json.loads(p.read_text()).get("summary") or {})
            if s.get("proxy_changed"):
                proxy = f"changes Chrome's proxy ({s.get('proxy_bypass_requests', 0)} requests rerouted, dashboard Quick run)"
        leaks = int(r["leak_hits"]) if r is not None and pd.notna(r["leak_hits"]) else 0
        if r is None:
            ours_txt = "not measured in this crawl"
        elif leaks:
            what = ", ".join(FIELD_NAMES.get(f, f) for f in str(r["leak_fields"]).split(","))
            ours_txt = f"leaked {what} to {r['leak_dest_hosts'].replace(',', ', ')}"
        else:
            ours_txt = "no leak observed" + (f"; {proxy}, so its content was not inspectable" if proxy else "")
        rows.append({"ext_id": ext_id, "name": r["name"] if r is not None else ext_id, "study": STUDIES[study],
                     "prior_finding": prior, "footprint_2026": ours_txt, "still_leaks": bool(leaks)})
    return pd.DataFrame(rows)


def build(settings: dict) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(comparison in long form: metric, study, value, note; overlap table). Shared by
    `make compare` and the dashboard's Prior work view."""
    from extensions.store import CSV_PATH
    our_rows, m = ours(path_setting(settings, "data_processed") / "metrics", CSV_PATH)
    df = pd.DataFrame(PRIOR + our_rows, columns=["metric", "study", "value", "note"])
    df["study"] = df["study"].map(STUDIES)
    return df, overlap(m, settings)


def main() -> None:
    settings = load_settings()
    metrics = path_setting(settings, "data_processed") / "metrics"
    df, ov = build(settings)
    df.to_csv(metrics / "prior_work_comparison.csv", index=False)
    ov.to_csv(metrics / "prior_work_overlap.csv", index=False)

    wide = df.pivot(index="metric", columns="study", values="value").reindex(dict.fromkeys(r[0] for r in PRIOR))
    print(wide[list(STUDIES.values())].to_string())
    per_ext = ov.groupby("ext_id")["still_leaks"].any()
    print(f"\n{int(per_ext.sum())} of {len(per_ext)} previously flagged extensions still leak:")
    print(ov[["name", "study", "footprint_2026"]].to_string(index=False))


if __name__ == "__main__":
    main()
