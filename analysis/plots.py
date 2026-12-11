"""Report figures from the processed tables (run after `make analyze`; fig10 also needs `make tls`).

Writes PNGs to report/figures/:
  fig1_domains_ecdf.png        distinct eTLD+1s per extension, ECDF by category              (RQ1)
  fig2_ext_domain_heatmap.png  extension x most-shared destinations, requests per run        (RQ1, RQ4)
  fig3_top_domains.png         destinations contacted by the most extensions, trackers marked (RQ4)
  fig4_category_overlap.png    Jaccard overlap of contacted eTLD+1 sets between categories   (RQ4)
  fig5_phases.png              extension requests per run by session phase, per category     (RQ3)
  fig6_scaling.png             cumulative extension requests vs pages browsed                (RQ3)
  fig7_trackers.png            share of each extension's requests that go to known trackers  (RQ4)
  fig8_leaks.png               extensions whose traffic carried each seeded value            (RQ5)
  fig9_tls_versions.png        TLS version Chrome negotiated for extension traffic (native)  (RQ2)
  fig10_tls_grades.png         TLS/CA grade of extension-contacted servers (sslyze)          (RQ2)

Footprint figures (1-8) use the mitm runs (3 reps per extension); TLS figures use the native runs,
where Chrome negotiates TLS itself. "Extension traffic" is the same definition as metrics.py:
label_final in ext-* or diff-only (--strict: ext-* only). Figures 1-4 count only *new*
destinations (hosts never contacted in a baseline run), so an extension re-fetching the visited
page's own CSS/fonts/images does not count as contacting that site. Traffic of tabs the extension
opened at install (label opened-tab) is not included. A figure is skipped, with a message, when
its input data is missing.

Usage: .venv/bin/python -m analysis.plots [--strict] [--out report/figures]
"""
from __future__ import annotations

import argparse
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import pandas as pd  # noqa: E402
from matplotlib.colors import ListedColormap, LogNorm  # noqa: E402

from analysis.metrics import ext_traffic  # noqa: E402
from common.config import load_extensions, load_settings, path_setting  # noqa: E402

# Study categories in a fixed order; each keeps its color in every figure.
CATEGORIES = ["adblock", "productivity", "shopping", "privacy_vpn", "notes_capture"]
CAT_LABEL = {"adblock": "Ad blockers", "productivity": "Productivity", "shopping": "Shopping",
             "privacy_vpn": "Privacy / VPN", "notes_capture": "Notes / capture"}
# Categorical slots 1-5 of the validated reference palette (adjacent CVD dE >= 9.1).
SERIES = ["#2a78d6", "#eb6834", "#1baf7a", "#eda100", "#e87ba4"]
CAT_COLOR = dict(zip(CATEGORIES, SERIES))
# Sequential blue ramp (steps 100-700) for magnitudes.
BLUE_RAMP = ["#cde2fb", "#b7d3f6", "#9ec5f4", "#86b6ef", "#6da7ec", "#5598e7", "#3987e5",
             "#2a78d6", "#256abf", "#1c5cab", "#184f95", "#104281", "#0d366b"]
STATUS = {"good": "#0ca30c", "warning": "#fab219", "serious": "#ec835a", "critical": "#d03b3b"}
INK, INK_2, MUTED, GRID, SURFACE = "#0b0b0b", "#52514e", "#8a8984", "#e5e4e0", "#ffffff"


def style() -> None:
    plt.rcParams.update({
        "figure.facecolor": SURFACE, "axes.facecolor": SURFACE, "savefig.facecolor": SURFACE,
        "font.size": 9, "axes.titlesize": 10, "axes.titleweight": "bold", "axes.titlelocation": "left",
        "axes.labelcolor": INK_2, "axes.edgecolor": GRID, "axes.linewidth": 0.8,
        "axes.spines.top": False, "axes.spines.right": False,
        "xtick.color": INK_2, "ytick.color": INK_2, "text.color": INK,
        "grid.color": GRID, "grid.linewidth": 0.6,
        "legend.frameon": False, "legend.fontsize": 8,
    })


def save(fig, out: Path, name: str) -> None:
    fig.savefig(out / f"{name}.png", dpi=200, bbox_inches="tight")
    plt.close(fig)
    print(f"  wrote {name}.png")


def present(cats) -> list[str]:
    s = set(cats)
    return [c for c in CATEGORIES if c in s]


# --------------------------------------------------------------------------- figures

def fig_domains_ecdf(df, study_runs, out):
    """RQ1: how many distinct organizations' domains (eTLD+1) each extension contacts."""
    exts = study_runs[["ext_id", "category"]].drop_duplicates()
    n = df.groupby("ext_id")["etld1"].nunique()
    exts = exts.assign(etld1s=exts["ext_id"].map(n).fillna(0))
    fig, ax = plt.subplots(figsize=(6.4, 3.6))
    for cat in present(exts["category"]):
        v = np.sort(exts.loc[exts["category"] == cat, "etld1s"].to_numpy())
        y = np.arange(1, len(v) + 1) / len(v)
        ax.step(np.r_[0, v], np.r_[0, y], where="post", lw=2, color=CAT_COLOR[cat],
                label=f"{CAT_LABEL[cat]} (n={len(v)})")
    ax.set_xlabel("distinct new eTLD+1s contacted by the extension (not seen in any baseline run)")
    ax.set_ylabel("fraction of extensions")
    ax.set_ylim(0, 1.02)
    ax.set_xlim(left=0)
    ax.grid(True, axis="both")
    ax.legend(loc="lower right")
    ax.set_title("Extension footprint: new destinations per extension")
    save(fig, out, "fig1_domains_ecdf")


def fig_heatmap(df, n_runs, names, out, top=30):
    """RQ1/RQ4: which extensions talk to which of the most widely shared destinations."""
    g = df.groupby("etld1")["ext_id"].nunique().sort_values(ascending=False)
    cols = g.index[:top].tolist()
    if not cols:
        return print("  skip fig2: no extension traffic")
    m = (df[df["etld1"].isin(cols)].groupby(["ext_id", "etld1"]).size().unstack(fill_value=0)
         .reindex(columns=cols, fill_value=0))
    m = m.div(m.index.map(n_runs).to_numpy(), axis=0)
    cat = df.drop_duplicates("ext_id").set_index("ext_id")["category"]
    order = sorted(m.index, key=lambda e: (CATEGORIES.index(cat[e]), -m.loc[e].sum()))
    m = m.loc[order]
    h = max(3.0, 0.17 * len(m) + 1.8)
    fig, (axc, ax) = plt.subplots(1, 2, figsize=(10, h), width_ratios=[0.25, 10], sharey=True)
    fig.subplots_adjust(wspace=0.02)
    data = np.ma.masked_equal(m.to_numpy(dtype=float), 0)
    cmap = ListedColormap(BLUE_RAMP[2:])
    cmap.set_bad(SURFACE)
    vmax = max(float(data.max()), 1.0) if data.count() else 1.0
    im = ax.imshow(data, aspect="auto", cmap=cmap, norm=LogNorm(vmin=min(0.3, vmax / 10), vmax=vmax),
                   interpolation="nearest")
    # Thin surface-colored gaps between cells.
    ax.set_xticks(np.arange(-.5, len(cols)), minor=True)
    ax.set_yticks(np.arange(-.5, len(m)), minor=True)
    ax.grid(which="minor", color=SURFACE, linewidth=1.2)
    ax.tick_params(which="minor", length=0)
    ax.set_xticks(range(len(cols)), cols, rotation=60, ha="right", fontsize=7)
    ax.set_yticks(range(len(m)), [names.get(e, e) for e in m.index], fontsize=7)
    ax.tick_params(axis="y", length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    # Category strip on the left.
    strip = np.array([[CATEGORIES.index(cat[e])] for e in m.index])
    axc.imshow(strip, aspect="auto", cmap=ListedColormap(SERIES), vmin=0, vmax=len(SERIES) - 1,
               interpolation="nearest")
    axc.set_xticks([])
    for s in axc.spines.values():
        s.set_visible(False)
    axc.tick_params(axis="y", length=0)
    handles = [plt.Rectangle((0, 0), 1, 1, color=CAT_COLOR[c]) for c in present(cat[m.index])]
    ax.legend(handles, [CAT_LABEL[c] for c in present(cat[m.index])], loc="lower left",
              ncol=5, bbox_to_anchor=(0, 1.0), borderaxespad=0.3, handlelength=1, fontsize=7.5)
    cb = fig.colorbar(im, ax=ax, fraction=0.02, pad=0.01)
    cb.set_label("requests per run (log)", color=INK_2)
    cb.outline.set_visible(False)
    fig.suptitle(f"Extensions x the {len(cols)} new destinations contacted by the most extensions",
                 x=0.12, ha="left", fontweight="bold", fontsize=10, y=0.96 + 0.1 / h)
    save(fig, out, "fig2_ext_domain_heatmap")


def fig_top_domains(df, out, top=20):
    """RQ4: destinations shared by many extensions, and which are known trackers."""
    g = df.groupby("etld1").agg(n_ext=("ext_id", "nunique"), tracker=("is_tracker", "any"),
                                org=("org", lambda s: s.dropna().iloc[0] if s.notna().any() else None))
    g = g.sort_values(["n_ext"], ascending=False).head(top).iloc[::-1]
    if g.empty:
        return print("  skip fig3: no extension traffic")
    fig, ax = plt.subplots(figsize=(6.4, 0.24 * len(g) + 1.2))
    colors = [SERIES[1] if t else SERIES[0] for t in g["tracker"]]
    ax.barh(range(len(g)), g["n_ext"], color=colors, height=0.72, edgecolor=SURFACE, linewidth=1)
    labels = [f"{d}  ({o})" if isinstance(o, str) and o.lower() not in d else d for d, o in zip(g.index, g["org"])]
    ax.set_yticks(range(len(g)), labels, fontsize=8)
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("number of extensions contacting it")
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.grid(True, axis="x")
    ax.set_axisbelow(True)
    ax.legend([plt.Rectangle((0, 0), 1, 1, color=SERIES[1]), plt.Rectangle((0, 0), 1, 1, color=SERIES[0])],
              ["known tracker / ad network", "not on tracker lists"], loc="lower right")
    ax.set_title("New destinations contacted by the most extensions")
    save(fig, out, "fig3_top_domains")


def fig_overlap(df, out):
    """RQ4: how similar are the destination sets of different categories (Jaccard)."""
    cats = present(df["category"])
    if len(cats) < 2:
        return print("  skip fig4: need >= 2 categories with traffic")
    sets = {c: set(df.loc[df["category"] == c, "etld1"].dropna()) for c in cats}
    j = np.array([[len(sets[a] & sets[b]) / len(sets[a] | sets[b]) if sets[a] | sets[b] else 0
                   for b in cats] for a in cats])
    fig, ax = plt.subplots(figsize=(4.8, 4.0))
    off = np.ma.masked_where(np.eye(len(cats), dtype=bool), j)
    cmap = ListedColormap(BLUE_RAMP)
    cmap.set_bad("#f0efec")
    hi = max(float(off.max()) if off.count() else 0.1, 0.05)
    ax.imshow(off, cmap=cmap, vmin=0, vmax=hi)
    for i in range(len(cats)):
        for k in range(len(cats)):
            if i == k:
                txt, col = f"{len(sets[cats[i]])}\nsites", INK_2
            else:
                txt = f"{j[i, k]:.2f}\n{len(sets[cats[i]] & sets[cats[k]])} shared"
                col = SURFACE if j[i, k] > 0.6 * hi else INK
            ax.text(k, i, txt, ha="center", va="center", fontsize=7, color=col)
    lbl = [CAT_LABEL[c] for c in cats]
    ax.set_xticks(range(len(cats)), lbl, rotation=30, ha="right")
    ax.set_yticks(range(len(cats)), lbl)
    ax.tick_params(length=0)
    for s in ax.spines.values():
        s.set_visible(False)
    ax.set_title("New-destination overlap between categories (Jaccard)")
    save(fig, out, "fig4_category_overlap")


PHASES = [("install", "Install + idle (first 60 s)"), ("browse", "Browsing 10 pages"),
          ("post_idle", "Idle after browsing (60 s)")]


def fig_phases(df, study_runs, out):
    """RQ3: when extension traffic happens - at install, while browsing, or while idle."""
    d = df.assign(ph=df["phase"].replace({"startup": "install", "install_idle": "install"}))
    per_run = d.groupby(["run_id", "ph"]).size().unstack(fill_value=0)
    per_run = per_run.reindex(study_runs["run_id"], fill_value=0)
    per_run["category"] = study_runs.set_index("run_id")["category"]
    mean = per_run.groupby("category")[[p for p, _ in PHASES if p in per_run]].mean()
    cats = [c for c in present(study_runs["category"]) if c in mean.index]
    if not cats:
        return print("  skip fig5: no runs")
    mean = mean.reindex(index=cats, columns=[p for p, _ in PHASES], fill_value=0)
    fig, ax = plt.subplots(figsize=(6.4, 0.45 * len(cats) + 1.4))
    left = np.zeros(len(cats))
    for (p, label), color in zip(PHASES, SERIES[:3]):
        ax.barh(range(len(cats)), mean[p], left=left, color=color, height=0.6, label=label,
                edgecolor=SURFACE, linewidth=2)
        left += mean[p].to_numpy()
    for i, total in enumerate(left):
        ax.text(total, i, f"  {total:.0f}", va="center", fontsize=8, color=INK_2)
    ax.set_yticks(range(len(cats)), [CAT_LABEL[c] for c in cats])
    ax.invert_yaxis()
    ax.tick_params(axis="y", length=0)
    ax.set_xlabel("mean extension requests per run (mitm)")
    ax.grid(True, axis="x")
    ax.set_axisbelow(True)
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.22 if len(cats) > 2 else -0.4), ncol=3)
    ax.set_title("When extension traffic happens, by session phase")
    save(fig, out, "fig5_phases")


def fig_scaling(df, study_runs, page_names, out):
    """RQ3: does extension traffic grow with the number of pages browsed?"""
    b = df[df["phase"] == "browse"].dropna(subset=["page_idx"])
    n_pages = int(len(page_names)) or 10
    per = b.groupby(["run_id", "page_idx"]).size().unstack(fill_value=0)
    per = per.reindex(index=study_runs["run_id"], columns=range(n_pages), fill_value=0)
    cum = per.cumsum(axis=1)
    cum["category"] = study_runs.set_index("run_id")["category"]
    m = cum.groupby("category").mean()
    cats = [c for c in present(study_runs["category"]) if c in m.index]
    if not cats:
        return print("  skip fig6: no runs")
    fig, ax = plt.subplots(figsize=(6.8, 3.8))
    x = np.arange(1, n_pages + 1)
    for cat in cats:
        y = m.loc[cat, list(range(n_pages))].to_numpy(dtype=float)
        ax.plot(x, y, lw=2, color=CAT_COLOR[cat], marker="o", ms=4.5, mec=SURFACE, mew=1.2,
                label=CAT_LABEL[cat])
    ax.set_xticks(x, [f"{i}\n{n}" for i, n in zip(x, page_names)] if page_names else x, fontsize=6.5)
    ax.set_xlabel("pages browsed (1-5 controlled test pages, 6-10 real sites)")
    ax.set_ylabel("cumulative extension requests\n(mean per run)")
    ax.grid(True, axis="y")
    ax.set_ylim(bottom=0)
    ax.legend(loc="upper left")
    ax.set_title("Extension traffic vs. pages browsed")
    save(fig, out, "fig6_scaling")


def fig_trackers(df, names, out):
    """RQ4: share of each extension's requests that go to known tracker/ad domains."""
    pe = df.groupby("ext_id").agg(category=("category", "first"), pct=("is_tracker", "mean"),
                                  n=("url", "size"))
    pe["pct"] *= 100
    cats = present(pe["category"])
    if not cats:
        return print("  skip fig7: no extension traffic")
    fig, ax = plt.subplots(figsize=(6.4, 3.8))
    rng = np.random.default_rng(0)
    pe["x"] = pe["category"].map({c: i for i, c in enumerate(cats)}) + rng.uniform(-0.18, 0.18, len(pe))
    for i, cat in enumerate(cats):
        v = pe[pe["category"] == cat]
        ax.scatter(v["x"], v["pct"], s=36, color=CAT_COLOR[cat], edgecolor=SURFACE, linewidth=1.2, zorder=3)
        med = v["pct"].median()
        ax.plot([i - 0.3, i + 0.3], [med, med], color=INK, lw=1.5, zorder=4)
    # Name the top few; nudge labels apart vertically when their dots are close.
    last_y = None
    for e, r in pe[pe["pct"] > 0].sort_values("pct", ascending=False).head(4).iterrows():
        y = r["pct"] if last_y is None else min(r["pct"], last_y - 5)
        ax.annotate(names.get(e, e), (r["x"], r["pct"]), xytext=(r["x"] + 0.08, y), fontsize=7,
                    color=INK_2, va="center",
                    arrowprops=dict(arrowstyle="-", color=MUTED, lw=0.6) if abs(y - r["pct"]) > 1 else None)
        last_y = y
    ax.set_xticks(range(len(cats)), [f"{CAT_LABEL[c]}\n(n={(pe['category'] == c).sum()})" for c in cats])
    ax.tick_params(axis="x", length=0)
    ax.set_ylabel("% of the extension's requests\nto known trackers")
    ax.set_ylim(-3, 103)
    ax.grid(True, axis="y")
    ax.set_axisbelow(True)
    ax.text(1.0, 1.02, "dot = one extension, bar = category median", transform=ax.transAxes,
            ha="right", fontsize=7, color=MUTED)
    ax.set_title("Tracker share of extension traffic")
    save(fig, out, "fig7_trackers")


FIELD_LABEL = {"canary": "page URL / content ID", "search": "search query", "keystroke-partial": "partial keystrokes",
               "username": "username", "password": "password", "email": "email", "phone": "phone",
               "fullname": "full name", "address": "address", "comment": "comment text", "card": "card number"}


def fig_leaks(leaks, out):
    """RQ5: which seeded values left the browser in extension traffic, and in how many extensions."""
    if leaks.empty:
        return print("  skip fig8: no leaks.parquet")
    lk = leaks[leaks["label_final"].str.match(r"ext-|diff-only", na=False) & ~leaks["via_referer"]
               & ~leaks["category"].isin(["groundtruth", "tlstest"])]
    if lk.empty:
        return print("  skip fig8: no seeded values found in study-extension traffic")
    g = lk.groupby("field").agg(n_ext=("ext_id", "nunique"),
                                http=("scheme", lambda s: (s == "http").any())).sort_values("n_ext")
    fig, ax = plt.subplots(figsize=(6.4, 0.3 * len(g) + 1.2))
    ax.barh(range(len(g)), g["n_ext"], color=SERIES[0], height=0.65)
    for i, (n, http) in enumerate(zip(g["n_ext"], g["http"])):
        ax.text(n, i, f"  {n}" + ("  (some over plaintext HTTP)" if http else ""), va="center",
                fontsize=8, color=INK_2)
    ax.set_yticks(range(len(g)), [FIELD_LABEL.get(f, f) for f in g.index])
    ax.tick_params(axis="y", length=0)
    ax.xaxis.get_major_locator().set_params(integer=True)
    ax.set_xlabel("number of extensions whose traffic carried the seeded value")
    ax.grid(True, axis="x")
    ax.set_axisbelow(True)
    ax.set_title("Seeded values found in extension traffic (excl. Referer-only)")
    save(fig, out, "fig8_leaks")


TLS_BUCKETS = [("TLS 1.3", SERIES[0]), ("TLS 1.2", SERIES[2]), ("TLS 1.0/1.1", SERIES[3]),
               ("plaintext HTTP", STATUS["critical"]), ("not recorded", "#c3c2b7")]


def fig_tls_versions(reqs_all, out):
    """RQ2: what Chrome actually negotiated for extension requests (native runs, no proxy)."""
    nat = reqs_all[reqs_all["mode"] == "native"]
    if nat.empty:
        return print("  skip fig9: no native runs")

    def bucket(r):
        if not r["is_tls"]:
            return "plaintext HTTP"
        p = r["sec_protocol"]
        if isinstance(p, str) and p:
            return p if p in ("TLS 1.3", "TLS 1.2") else "TLS 1.0/1.1"
        return "not recorded"

    nat = nat.assign(b=nat.apply(bucket, axis=1))
    share = nat.groupby("category")["b"].value_counts(normalize=True).unstack(fill_value=0) * 100
    counts = nat.groupby("category").size()
    cats = [c for c in present(nat["category"])]
    share = share.reindex(index=cats, columns=[b for b, _ in TLS_BUCKETS], fill_value=0)
    fig, ax = plt.subplots(figsize=(6.4, 0.45 * len(cats) + 1.5))
    left = np.zeros(len(cats))
    for b, color in TLS_BUCKETS:
        if share[b].sum() == 0:
            continue
        ax.barh(range(len(cats)), share[b], left=left, color=color, height=0.6, label=b,
                edgecolor=SURFACE, linewidth=2)
        left += share[b].to_numpy()
    ax.set_yticks(range(len(cats)), [f"{CAT_LABEL[c]} ({counts[c]} req)" for c in cats])
    ax.invert_yaxis()
    ax.tick_params(axis="y", length=0)
    ax.set_xlim(0, 100)
    ax.set_xlabel("% of extension requests (native runs)")
    ax.legend(loc="upper center", bbox_to_anchor=(0.5, -0.25 if len(cats) > 2 else -0.45), ncol=5)
    ax.set_title("Transport protection Chrome negotiated for extension traffic")
    save(fig, out, "fig9_tls_versions")


GRADES = [("A", STATUS["good"]), ("A-", STATUS["good"]), ("B", STATUS["warning"]),
          ("C", STATUS["serious"]), ("F", STATUS["critical"])]


def fig_tls_grades(metrics_dir, out):
    """RQ2: how well configured are the servers extensions talk to (sslyze grade per host)."""
    p = metrics_dir / "tls_security.csv"
    try:
        sec = pd.read_csv(p)
    except (FileNotFoundError, pd.errors.EmptyDataError):
        return print("  skip fig10: run `make tls` then `make analyze` first")
    if sec.empty or "grade" not in sec:
        return print("  skip fig10: tls_security.csv is empty")
    if "categories" in sec:
        sec = sec[~sec["categories"].fillna("").str.fullmatch(r"(tlstest|groundtruth)?")]
    n = sec["grade"].value_counts().reindex([g for g, _ in GRADES], fill_value=0)
    fig, ax = plt.subplots(figsize=(5.2, 2.8))
    ax.bar(range(len(n)), n.to_numpy(), color=[c for _, c in GRADES], width=0.65)
    for i, v in enumerate(n):
        ax.text(i, v, f"{v}", ha="center", va="bottom", fontsize=8, color=INK_2)
    ax.set_xticks(range(len(n)), ["A\nno issues", "A-\nminor", "B\nmedium", "C\nhigh", "F\ncritical"])
    ax.tick_params(axis="x", length=0)
    ax.set_ylabel("servers (host:port)")
    ax.grid(True, axis="y")
    ax.set_axisbelow(True)
    ax.set_title(f"TLS/CA grade of {int(n.sum())} extension-contacted servers")
    save(fig, out, "fig10_tls_grades")


# --------------------------------------------------------------------------- main

def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--strict", action="store_true", help="only browser-log attributions (ext-*)")
    ap.add_argument("--out", default="report/figures")
    args = ap.parse_args()

    proc = path_setting(settings, "data_processed")
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    reqs = pd.read_parquet(proc / "requests.parquet")
    runs = pd.read_parquet(proc / "runs.parquet")
    leaks_p = proc / "leaks.parquet"
    leaks = pd.read_parquet(leaks_p) if leaks_p.exists() else pd.DataFrame()

    names = {r["ext_id"]: r["name"] for r in load_extensions(settings)}
    study = runs[runs["category"].isin(CATEGORIES)]
    if study.empty:
        print("no study-extension runs yet; nothing to plot")
        return
    df_all = ext_traffic(reqs, args.strict)
    df_all = df_all.assign(is_tracker=df_all["is_tracker"].fillna(False).astype(bool))
    mitm, mitm_runs = df_all[df_all["mode"] == "mitm"], study[study["mode"] == "mitm"]
    n_runs = mitm_runs.groupby("ext_id").size()
    page_names = (reqs[reqs["phase"] == "browse"].dropna(subset=["page_idx"])
                  .drop_duplicates("page_idx").sort_values("page_idx")["page"].tolist())

    style()
    print(f"{study['ext_id'].nunique()} study extensions, {len(mitm_runs)} mitm runs -> {out}/")
    new = mitm[~mitm["in_baseline"].astype(bool)]  # destinations never seen in a baseline run
    fig_domains_ecdf(new, mitm_runs, out)
    fig_heatmap(new, n_runs, names, out)
    fig_top_domains(new, out)
    fig_overlap(new, out)
    fig_phases(mitm, mitm_runs, out)
    fig_scaling(mitm, mitm_runs, page_names, out)
    fig_trackers(mitm, names, out)
    fig_leaks(leaks[leaks["mode"] == "mitm"] if len(leaks) else leaks, out)
    fig_tls_versions(df_all, out)
    fig_tls_grades(proc / "metrics", out)


if __name__ == "__main__":
    main()
