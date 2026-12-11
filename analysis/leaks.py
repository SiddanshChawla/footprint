"""Search outbound requests for each run's canaries (raw, encoded, hashed).

Searched locations: URL, request headers, request body (mitm mode, decoded
content-encoding), CDP postData (native mode), and outgoing WebSocket frames.

Decoding before matching (recursive, 2 levels):
  URL-encoding (x2), base64 / base64url, hex, LZString (URI-safe, base64,
  UTF-16), gzip / zlib / raw deflate, and printable-string extraction from
  binary bodies (protobuf, gRPC-web, msgpack).
Needles: every canary-derived value raw and hashed (md5/sha1/sha256), plus a
canary prefix ("cns" + 8 hex) that only matches where the full canary is
absent, i.e. a value captured mid-typing (field="keystroke-partial").

Matches against the page's own site and Referer headers are kept but flagged
so they can be filtered out; extension leaks are rows with an ext-* or
diff-only label_final.

Usage: .venv/bin/python -m analysis.leaks   -> data/processed/leaks.parquet
"""
from __future__ import annotations

import base64
import binascii
import gzip
import json
import re
import zlib
from urllib.parse import unquote_plus

import pandas as pd

from analysis.domains import etld1, host_of
from analysis.lzstring import decompress_from_base64, decompress_from_uri, decompress_from_utf16
from common.canary import needle_variants
from common.config import load_settings, path_setting

# Destinations the visited test pages themselves use. A seeded value reaching only these is
# most likely page traffic picked up in the extension's runs, not an extension leak, so
# "strict" leak counts and the disclosure check leave them out.
PAGE_SIDE_HOSTS = {"default.bbc-reporting-api.app", "www.youtube.com"}
# Phases with no test page open: requests then can only come from the extension (or Chrome).
IDLE_PHASES = ("startup", "install_idle", "post_idle")


def strict_leak(dest_hosts) -> bool:
    """True if a leak reached any destination other than the test pages' own services.
    dest_hosts: iterable of hostnames, or a comma-joined string."""
    if isinstance(dest_hosts, str):
        hosts = set(dest_hosts.split(","))
    elif isinstance(dest_hosts, (list, tuple, set)):
        hosts = set(dest_hosts)
    else:  # None / NaN: no leak destinations
        hosts = set()
    return bool({h for h in hosts if h} - PAGE_SIDE_HOSTS)

B64_TOKEN = re.compile(r"[A-Za-z0-9+/_-]{16,}={0,2}")
# base64 + URI-safe LZString alphabets; "=" only as trailing padding so that
# "d=<payload>" in a query string doesn't swallow the parameter name.
LZ_TOKEN = re.compile(r"[A-Za-z0-9+/$-]{12,}={0,2}")
HEX_TOKEN = re.compile(r"(?:[0-9a-fA-F]{2}){12,}")
PRINTABLE_RUN = re.compile(rb"[\x20-\x7e]{6,}")
MAX_TOKEN = 20_000
PREFIX_LEN = 11  # "cns" + 8 hex chars: 32 bits, unique enough within a run


def _mostly_printable(text: str) -> bool:
    return bool(text) and sum(ch.isprintable() or ch in "\n\r\t" for ch in text) / len(text) > 0.85


def bytes_to_text(raw: bytes) -> str:
    """Text view of a binary blob. Decompresses gzip/zlib/raw-deflate; for
    binary formats (protobuf, gRPC frames, msgpack) keeps the printable runs,
    which is where string fields like identifiers and URLs live."""
    for attempt in (lambda b: gzip.decompress(b) if b[:2] == b"\x1f\x8b" else None,
                    lambda b: zlib.decompress(b) if b[:1] == b"\x78" else None,
                    lambda b: zlib.decompress(b, -15)):
        try:
            out = attempt(raw)
        except (OSError, zlib.error, EOFError):
            out = None
        if out:
            raw = out
            break
    text = raw.decode("utf-8", "replace")
    if _mostly_printable(text):
        return text
    return "\n".join(m.decode() for m in PRINTABLE_RUN.findall(raw))


def _b64(token: str) -> str | None:
    t = token.replace("-", "+").replace("_", "/")
    t += "=" * (-len(t) % 4)
    try:
        raw = base64.b64decode(t, validate=True)
    except (binascii.Error, ValueError):
        return None
    text = bytes_to_text(raw)
    return text or None


def _hex(token: str) -> str | None:
    try:
        text = bytes_to_text(bytes.fromhex(token))
    except ValueError:
        return None
    return text or None


def _lz(token: str) -> str | None:
    for fn in (decompress_from_uri, decompress_from_base64):
        out = fn(token)
        if out and _mostly_printable(out):
            return out
    return None


def expand(text: str, depth: int = 2) -> list[tuple[str, str]]:
    """(transport_encoding, lowercased text) layers for one input string.

    Layers: raw, URL-decoded (x2), and recursively (depth levels) base64,
    hex, and LZString (URI-safe / base64 / UTF-16) decodings of tokens.
    """
    out = [("raw", text)]
    u1 = unquote_plus(text)
    if u1 != text:
        out.append(("urlenc", u1))
        u2 = unquote_plus(u1)
        if u2 != u1:
            out.append(("urlenc2", u2))
    if depth > 0:
        for _, layer in list(out):
            decoded: list[tuple[str, str]] = []
            for tok in B64_TOKEN.findall(layer):
                if len(tok) <= MAX_TOKEN and (dec := _b64(tok)):
                    decoded.append(("base64", dec))
            for tok in HEX_TOKEN.findall(layer):
                if len(tok) <= MAX_TOKEN and (dec := _hex(tok)):
                    decoded.append(("hex", dec))
            for tok in LZ_TOKEN.findall(layer):
                if len(tok) <= MAX_TOKEN and (dec := _lz(tok)):
                    decoded.append(("lzstring", dec))
            # compressToUTF16 output is mostly non-ASCII; try the whole layer.
            if len(layer) <= MAX_TOKEN and sum(ord(c) > 0x7F for c in layer) > len(layer) / 2:
                if (dec := decompress_from_utf16(layer)) and _mostly_printable(dec):
                    decoded.append(("lzstring-utf16", dec))
            for enc, dec in decoded:
                out += [(enc if inner == "raw" else f"{enc}+{inner}", t) for inner, t in expand(dec, depth - 1)]
    return [(enc, t.lower()) for enc, t in out]


def texts_for_request(row: dict) -> list[tuple[str, str]]:
    """(location, text) pairs for one request row."""
    out = [("url", row.get("url") or "")]
    if isinstance(row.get("req_headers"), str):
        for k, v in json.loads(row["req_headers"]):
            out.append((f"header:{k.lower()}", v))
    body = row.get("req_body_b64")
    if isinstance(body, str) and body:
        out.append(("body", bytes_to_text(base64.b64decode(body))))
    elif isinstance(row.get("post_data"), str):
        out.append(("body", row["post_data"]))
    return out


def run_needles(canaries: list[dict]) -> tuple[re.Pattern | None, dict[str, tuple]]:
    """One alternation regex per run, plus needle -> (page, field, hash) lookup."""
    lookup: dict[str, tuple] = {}
    for page in canaries:
        for field, enc, needle in needle_variants(page["values"]):
            lookup.setdefault(needle, (page["page"], page["url"], field, enc))
        # Partial typed value: the regex is longest-first, so at any position
        # where the full canary is present it wins and this never fires.
        lookup.setdefault(page["canary"][:PREFIX_LEN], (page["page"], page["url"], "keystroke-partial", "raw"))
    if not lookup:
        return None, lookup
    pattern = re.compile("|".join(re.escape(n) for n in sorted(lookup, key=len, reverse=True)))
    return pattern, lookup


def find_leaks(reqs: pd.DataFrame, ws: pd.DataFrame, raw) -> pd.DataFrame:
    """Canary hits for every run in `reqs` (labeled requests table)."""
    hits = []
    for run_id, group in reqs.groupby("run_id"):
        canaries_path = raw / run_id / "canaries.json"
        if not canaries_path.exists():
            continue
        canaries = json.loads(canaries_path.read_text())
        pattern, lookup = run_needles(canaries)
        if pattern is None:
            continue
        items = [(r, texts_for_request(r)) for r in group.to_dict("records")]
        if len(ws):
            for w in ws[ws["run_id"] == run_id].to_dict("records"):
                payload = base64.b64decode(w["payload_b64"]).decode("utf-8", "replace")
                match = group[group["mitm_flow_id"] == w["mitm_flow_id"]].head(1).to_dict("records")
                ctx_row = match[0] if match else {"url": w["url"], "run_id": run_id}
                items.append((ctx_row, [("websocket", payload)]))

        for row, texts in items:
            seen = set()
            for location, text in texts:
                for transport, layer in expand(text):
                    for m in pattern.finditer(layer):
                        page, page_url, field, hash_enc = lookup[m.group(0)]
                        key = (location, field, hash_enc, page)
                        if key in seen:
                            continue
                        seen.add(key)
                        dest = row.get("fqdn") or host_of(row.get("url"))
                        hits.append({
                            "run_id": run_id, "ext_id": row.get("ext_id"), "category": row.get("category"),
                            "mode": row.get("mode"), "label_final": row.get("label_final"),
                            "label": row.get("label"), "mitm_flow_id": row.get("mitm_flow_id"),
                            "dest_fqdn": dest, "dest_etld1": etld1(dest), "scheme": row.get("scheme"),
                            "is_tracker": row.get("is_tracker"), "url": (row.get("url") or "")[:500],
                            "source_page": page, "page_etld1": etld1(host_of(page_url)),
                            "field": field, "value_encoding": hash_enc, "transport_encoding": transport,
                            "location": location,
                        })

    df = pd.DataFrame(hits)
    if len(df):
        df["same_site_as_page"] = df["dest_etld1"] == df["page_etld1"]
        df["via_referer"] = df["location"] == "header:referer"
    return df


def main() -> None:
    settings = load_settings()
    raw = path_setting(settings, "data_raw")
    proc = path_setting(settings, "data_processed")
    reqs = pd.read_parquet(proc / "requests.parquet")
    ws_path = proc / "mitm_ws.parquet"
    ws = pd.read_parquet(ws_path) if ws_path.exists() else pd.DataFrame()

    df = find_leaks(reqs, ws, raw)
    df.to_parquet(proc / "leaks.parquet", index=False)
    print(f"leaks.parquet: {len(df)} hits")
    if len(df):
        ext = df[df["label_final"].fillna("").str.match(r"ext-|diff-only")]
        print(f"{len(ext)} hits in extension-attributed requests")
        if len(ext):
            print(ext.groupby(["ext_id", "dest_fqdn", "field", "value_encoding", "transport_encoding", "location"])
                  .size().rename("hits").reset_index().head(40).to_string(index=False))


if __name__ == "__main__":
    main()
