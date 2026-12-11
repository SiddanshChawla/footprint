# Footprint

Mapping the network footprint of browser extensions. CS-6262 Computer Network Security - Project (Aarushi Bansal, Shivani Karthikeyan, Siddansh Chawla).

Footprint measures which destinations popular Manifest V3 Chrome extensions
contact, how that traffic is protected (TLS version, cipher suite,
certificate and CA), how much goes where and how often, and whether user or
site data leaves the browser. The full crawl covers 65 extensions in five
categories (ad blocking, notes/capture, privacy/VPN, productivity, shopping),
compared against a no-extension baseline and against prior studies
(Starov & Nikiforakis 2017, Ex-Ray 2017, Arcanum 2024).

Each run launches a fresh Chrome for Testing profile with at most one
extension, browses a fixed workload, and records traffic in three layers:

| Layer | Source | Gives |
|---|---|---|
| 1 | Chrome NetLog | every request + initiator origin (`chrome-extension://<id>`), TLS per socket |
| 2 | CDP, auto-attached to all targets | requests per target (incl. extension service workers), initiator stacks for content scripts, TLS details |
| 3 | mitmproxy addon + baseline diff | full request content for canary/leak search, real upstream cert chains |
| + | Chrome extension activity log | content-script injections, extension API calls, and resource loads triggered by DOM nodes an extension inserted (which Chrome otherwise reports as parser-initiated) |

Each run gets a health check (extension installed, service worker / content
scripts actually ran). Runs come out `complete`, `degraded` (retried
automatically, skipped by analysis), or `failed`; see `meta.json` → `health`.

Two modes per extension: `mitm` (through the proxy) and `native` (no proxy,
so CDP/NetLog record the TLS parameters Chrome actually negotiates).

## Setup

Requires Python 3.12, `unzip`, and macOS or Linux.

```sh
./setup.sh                # PYTHON=/opt/homebrew/bin/python3.12 ./setup.sh if needed
make download             # CWS extensions from extensions/extensions.csv
make smoke                # ~2 min end-to-end check
```

Two virtualenvs are used: `.venv` (crawler + analysis, includes sslyze) and
`.venv-mitm` (mitmproxy only), because mitmproxy and sslyze pin incompatible
`cryptography` versions.

The mitmproxy CA is trusted only inside each crawl profile via
`--ignore-certificate-errors-spki-list`; nothing is added to the system keychain.

## Workflow

```sh
make groundtruth          # validate attribution with the 3 test extensions
make crawl                # full crawl; resumable, skips completed runs
make analyze              # normalize -> attribute -> leaks -> metrics
make validate             # attribution precision/recall on ground truth
make tls                  # sslyze scan + TLS/CA grading of extension-contacted hosts
make enrich               # add first-party / store / proxy columns to metrics CSVs without raw data
make compare              # comparison with Starov 2017 / Ex-Ray 2017 / Arcanum 2024
```

## Store details, first party, and proxy changes

- `make store` parses each extension's Chrome Web Store listing (users, rating, developer,
  website/email, privacy-practices disclosure) into `data/crx/<id>/store.json` and
  `extensions/store_metadata.csv`. `make download` runs it too.
- `analysis/first_party.py` labels each destination `first` (the developer's own domains, from
  the listing and manifest, or owned by the same company per DuckDuckGo's entity map) or `third`.
- `analysis/proxy_check.py` flags runs where an extension changed Chrome's proxy (VPN/proxy
  extensions), using NetLog's proxy config changes and the proxy each request resolved to.
- Disclosure mismatch = the listing declares no data collection, yet seeded data left the browser
  to a destination other than the test pages' own services (`analysis/leaks.py: strict_leak`).
  Tracker sites contacted while no test page was open are listed separately (`idle_trackers`).
- No raw data? `make enrich` adds these columns to the committed metrics CSVs: first party and
  store columns exactly (from `domains.csv` and `store_metadata.csv`), proxy columns from whatever
  runs exist locally (blank otherwise).
- The dashboard shows users/rating in the header, first/third party per destination, a
  "What the store listing says" card on the Behavior tab, and warns when an extension changes the
  proxy or when its "collects no data" disclosure doesn't match what was measured.

## TLS and CA security

`analysis/tls_scan.py` scans every HTTPS host:port an extension contacted (sslyze:
protocol versions, cipher suites, full certificate chain, Heartbleed, ROBOT, CCS
injection, compression, fallback SCSV, renegotiation, HSTS). `analysis/tls_security.py`
grades each host **A** (no issues), **A-** (minor: no TLS 1.3, no HSTS), **B** (medium:
accepts TLS 1.0/1.1 or 3DES, no forward secrecy, CA on watchlist), **C** (high: still accepts SSL 3.0,
RC4/NULL/EXPORT ciphers, CRIME, a CA Chrome distrusts for new certs), or **F** (critical:
compromised or untrusted CA, expired certificate, SHA-1 signature, RSA < 2048, SSL 2.0,
Heartbleed/ROBOT, or a recoverable private key). Native runs add the chains Chrome actually received (NetLog) and
what it actually negotiated.

- Every certificate in a chain (leaf, intermediates, root) is tested for trivially weak keys:
  EC keys equal to k·G for small k (the October 2026 eMudhra intermediates had private keys
  4, 56, 66, ...), and RSA keys with small factors or close primes (`common/weakkeys.py`).
- `config/ca_watchlist.yaml` lists compromised or distrusted CAs (eMudhra/emSign, Entrust,
  Chunghwa Telecom, NetLock, legacy Symantec, WoSign/StartCom, Camerfirma, TrustCor). Only
  the CA side of the chain is matched, not the certificate's owner. Add entries as new
  incidents happen; no rescan is needed.
- `make tls` prints the per-host report; `make analyze` writes `metrics/tls_security.csv`
  and a `tls_grade` column in `per_extension.csv`. The dashboard's TLS tab shows the grades.
- The `TLS test: weak servers` extension (`bpbpcphbbimodflibbpiiggeoefacolb`, category
  `tlstest`) contacts badssl.com's deliberately broken servers, for checking the grading and
  demoing the dashboard. It is excluded from the study metrics.

## Dashboard

![Footprint dashboard showing results for the Honey extension](docs/dashboard.png)

```sh
make dashboard            # then open http://127.0.0.1:8000
```

Paste a Chrome Web Store link (or a bare extension ID) and pick a profile:

- **Quick (~5 min):** one proxied + one native session with short durations.
- **Standard (~30 min):** the reps and durations from `settings.yaml`.

The server downloads the extension, runs fresh baselines if the latest are
older than 6 hours, then crawls. While a session runs, the page shows the
current page being visited, live request counters, and a feed of requests
attributed to the extension. Charts and tables fill in after each finished
session, and a TLS scan of the contacted hosts runs at the end.

- If enough complete runs already exist, submitting again only re-analyzes;
  tick "Re-crawl" to collect new runs. Results are saved in
  `data/processed/dashboard/<ext_id>.json`.
- Jobs run one at a time (the crawler uses fixed ports for mitmproxy and the
  test site), so don't run `make crawl` while the dashboard is measuring.
- The server listens on 127.0.0.1 only and has **no authentication**: anyone
  who can reach the port can start crawls from this machine. Keep it local.
- API docs: http://127.0.0.1:8000/api/docs

Useful crawler flags (`.venv/bin/python -m crawler.run_crawl --help`):
`--category adblock`, `--ids <id> ...`, `--modes mitm`, `--quick`, `--headless`, `--dry-run`.

## Layout

```
config/            settings.yaml (pinned Chrome version, durations, ports), workload.yaml (pages), ca_watchlist.yaml
extensions/        extensions.csv (69-extension study list; "risky:" notes), download.py (CRX -> unpacked, keeps CWS ID), store.py (CWS listing details)
crawler/           run_crawl.py (batch), session.py (one run), cdp_logger.py, chrome_setup.py, workload.py
proxy/             mitm_addon.py (runs in .venv-mitm), runner.py
testpages/         server.py + templates (canary pages on *.cnstest.test), groundtruth/ test extensions
analysis/          loaders, normalize, attribute, trackers, leaks, tls_scan, tls_security, first_party, proxy_check, prior_work, metrics, validate_groundtruth
common/            config, canary generation, certs, CRX parsing, weakkeys
dashboard/         server.py (FastAPI + SSE), jobs.py (queue, live tailing), results.py, static/ (UI, vendored Chart.js)
scripts/           install_chrome.py, gt_keys.py
setup.sh           one-time environment setup (venvs, Chrome for Testing, certs)
data/              raw/ (per-run logs), crx/, processed/ (Parquet + metrics CSVs); all gitignored except metrics
```

## Run output (`data/raw/<run_id>/`)

`meta.json` (status, Chrome args, tabs), `phases.jsonl`, `canaries.json`,
`netlog.json`, `cdp.jsonl`, `mitm.jsonl`, `flows.mitm`, `testsite.jsonl`
(server-side receipts for the controlled site; ground truth), `activity.sqlite`
(extension activity log).

## Leak detection

`analysis/leaks.py` searches URLs, headers, bodies, and WebSocket frames for
each run's canaries after decoding URL-encoding, base64, hex, LZString
(`analysis/lzstring.py`, checked against lz-string 1.5.0), gzip/zlib/deflate,
and printable strings inside binary bodies (protobuf, gRPC-web). Values are
also matched as md5/sha1/sha256 hashes. Forms are typed one character at a
time; a canary prefix that appears without the full canary is reported as
`keystroke-partial` (captured mid-typing).

## Baseline diff

A host only counts as `diff-only` when its pattern (random subdomain labels
collapsed to `*`) never appears in any baseline run and recurs in at least
`crawl.diff_min_runs` of the extension's runs. Baselines run every
`crawl.baseline_every` extension runs.

## Adding extensions

Add rows to `extensions/extensions.csv` (`ext_id,name,category,source,notes`,
with `source=cws`), then `make download`. The downloader verifies the CRX key
matches the ID and flags non-MV3 packages.

## Known limitations

- Requests an extension makes before the CDP logger attaches (right at browser
  start) are only in NetLog.
- The activity log uses Chrome's `--enable-extension-activity-log-testing`
  switch to keep full arguments; it's a testing switch and could change
  between Chrome versions, so re-run `make groundtruth` after bumping Chrome.
- `diff-only` needs at least 2 runs of an extension to apply the recurrence
  filter; with a single run it falls back to baseline exclusion only.
- VPN/proxy extensions can override Chrome's proxy setting and bypass mitmproxy;
  NetLog still records their requests, and such runs are flagged (`proxy_changed`). VPNs that
  only connect after a click in their popup may stay off during an unattended run.
- Native-messaging companion apps send traffic outside Chrome and are not captured.
- Real sites change between runs; baselines are interleaved to limit drift.
