"""Active TLS scan (sslyze) of every host extensions contacted over HTTPS.

mitmproxy can't tell us how Chrome and the real server negotiate, so this
records what each destination supports: protocol versions (incl. legacy
SSL 2.0 / 3.0 / TLS 1.0 / 1.1), accepted cipher suites, the full certificate
chain (CA, key type/size, signature hash, and a weak-private-key check per
certificate), trust validation, Heartbleed / ROBOT / CCS injection /
compression / fallback SCSV / renegotiation, and HSTS. Results are cached
per host:port; only new targets are scanned unless --force.
analysis/tls_security.py grades the results.

Usage: .venv/bin/python -m analysis.tls_scan [--all-hosts] [--force]
"""
from __future__ import annotations

import argparse
import ipaddress
import json
from urllib.parse import urlsplit

import pandas as pd
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID
from sslyze import (
    ScanCommand,
    ScanCommandAttemptStatusEnum,
    Scanner,
    ServerHostnameCouldNotBeResolved,
    ServerNetworkLocation,
    ServerScanRequest,
    ServerScanStatusEnum,
)

from analysis.tls_security import cert_record
from common.config import load_settings, path_setting

VERSIONS = {
    "ssl_2_0": "ssl_2_0_cipher_suites", "ssl_3_0": "ssl_3_0_cipher_suites",
    "tls_1_0": "tls_1_0_cipher_suites", "tls_1_1": "tls_1_1_cipher_suites",
    "tls_1_2": "tls_1_2_cipher_suites", "tls_1_3": "tls_1_3_cipher_suites",
}
COMMANDS = {
    ScanCommand.CERTIFICATE_INFO, ScanCommand.SSL_2_0_CIPHER_SUITES, ScanCommand.SSL_3_0_CIPHER_SUITES,
    ScanCommand.TLS_1_0_CIPHER_SUITES, ScanCommand.TLS_1_1_CIPHER_SUITES, ScanCommand.TLS_1_2_CIPHER_SUITES,
    ScanCommand.TLS_1_3_CIPHER_SUITES, ScanCommand.HTTP_HEADERS, ScanCommand.HEARTBLEED, ScanCommand.ROBOT,
    ScanCommand.OPENSSL_CCS_INJECTION, ScanCommand.TLS_COMPRESSION, ScanCommand.TLS_FALLBACK_SCSV,
    ScanCommand.SESSION_RENEGOTIATION,
}
# (scan result attribute, result field, output column)
VULN_CHECKS = [
    ("heartbleed", "is_vulnerable_to_heartbleed", "vuln_heartbleed"),
    ("openssl_ccs_injection", "is_vulnerable_to_ccs_injection", "vuln_ccs_injection"),
    ("robot", "robot_result", "vuln_robot"),
    ("tls_compression", "supports_compression", "supports_compression"),
    ("tls_fallback_scsv", "supports_fallback_scsv", "supports_fallback_scsv"),
    ("session_renegotiation", "supports_secure_renegotiation", "supports_secure_renegotiation"),
]


def _attr(name, oid):
    vals = name.get_attributes_for_oid(oid)
    return vals[0].value if vals else None


def parse_target(target: str) -> tuple[str, int]:
    """'host' or 'host:port' -> (host, port)."""
    host, sep, port = target.rpartition(":")
    return (host, int(port)) if sep and port.isdigit() and ":" not in host else (target, 443)


def targets_from_urls(urls, exclude_suffix: str | None = None) -> list[str]:
    """'host' or 'host:port' targets for every https/wss URL (ports other than 443 are kept)."""
    out = set()
    for u in urls:
        try:
            s = urlsplit(u)
            port = s.port
        except (ValueError, TypeError):
            continue
        if s.scheme not in ("https", "wss") or not s.hostname or _is_ip(s.hostname):
            continue
        if exclude_suffix and s.hostname.endswith(exclude_suffix):
            continue
        out.add(s.hostname if port in (None, 443) else f"{s.hostname}:{port}")
    return sorted(out)


def _is_ip(host: str) -> bool:
    try:
        ipaddress.ip_address(host.strip("[]"))
        return True
    except ValueError:
        return False


def summarize(result) -> dict:
    host = result.server_location.hostname
    row = {"host": host, "port": result.server_location.port, "scan_status": result.scan_status.name,
           "connectivity": result.connectivity_status.name if result.connectivity_status else None}
    if result.scan_status != ServerScanStatusEnum.COMPLETED or result.scan_result is None:
        trace = result.connectivity_error_trace
        row["error"] = "".join(trace.format())[-300:] if trace else None
        return row
    sr = result.scan_result
    for ver, attr in VERSIONS.items():
        attempt = getattr(sr, attr)
        if attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
            accepted = [c.cipher_suite.name for c in attempt.result.accepted_cipher_suites]
            row[f"supports_{ver}"] = bool(accepted)
            row[f"ciphers_{ver}"] = ",".join(accepted) or None
        else:
            row[f"supports_{ver}"] = None
    ci = sr.certificate_info
    if ci.status == ScanCommandAttemptStatusEnum.COMPLETED and ci.result.certificate_deployments:
        dep = ci.result.certificate_deployments[0]
        chain = dep.received_certificate_chain
        leaf = chain[0]
        key = leaf.public_key()
        row.update({
            "cert_subject_cn": _attr(leaf.subject, NameOID.COMMON_NAME),
            "cert_issuer_cn": _attr(leaf.issuer, NameOID.COMMON_NAME),
            "cert_issuer_org": _attr(leaf.issuer, NameOID.ORGANIZATION_NAME),
            "cert_root_org": _attr(chain[-1].issuer, NameOID.ORGANIZATION_NAME),
            "cert_not_before": leaf.not_valid_before_utc.isoformat(),
            "cert_not_after": leaf.not_valid_after_utc.isoformat(),
            "cert_lifetime_days": (leaf.not_valid_after_utc - leaf.not_valid_before_utc).days,
            "cert_chain_len": len(chain),
            "cert_key_type": "RSA" if isinstance(key, rsa.RSAPublicKey) else "EC" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__,
            "cert_key_bits": getattr(key, "key_size", None),
            "cert_sig_hash": leaf.signature_hash_algorithm.name if leaf.signature_hash_algorithm else None,
            "cert_trusted_mozilla": any(p.was_validation_successful for p in dep.path_validation_results
                                        if "mozilla" in p.trust_store.name.lower()),
            "cert_is_ev": dep.leaf_certificate_is_ev,
            "cert_sct_count": dep.leaf_certificate_signed_certificate_timestamps_count,
        })
        # Full chain: the verified one (ends at the trusted root) when validation worked,
        # otherwise what the server sent.
        ok = [p for p in dep.path_validation_results if p.was_validation_successful]
        full = ok[0].verified_certificate_chain if ok and ok[0].verified_certificate_chain else chain
        row["cert_chain"] = json.dumps([cert_record(c) for c in full])
        row["cert_trusted"] = bool(ok)
        errs = [str(p.validation_error) for p in dep.path_validation_results if p.validation_error]
        row["cert_validation_error"] = errs[0][:200] if errs and not ok else None
        row["cert_root_org"] = _attr(full[-1].subject, NameOID.ORGANIZATION_NAME) or row["cert_root_org"]
    for attr, field, col in VULN_CHECKS:
        attempt = getattr(sr, attr)
        if attempt.status == ScanCommandAttemptStatusEnum.COMPLETED:
            v = getattr(attempt.result, field)
            row[col] = v.name if hasattr(v, "name") else v
    hh = sr.http_headers
    if hh.status == ScanCommandAttemptStatusEnum.COMPLETED and hh.result.strict_transport_security_header:
        row["hsts_max_age"] = hh.result.strict_transport_security_header.max_age
    return row


def main() -> None:
    settings = load_settings()
    ap = argparse.ArgumentParser()
    ap.add_argument("--all-hosts", action="store_true", help="scan page hosts too, not just extension-attributed")
    ap.add_argument("--force", action="store_true")
    args = ap.parse_args()

    proc = path_setting(settings, "data_processed")
    reqs = pd.read_parquet(proc / "requests.parquet")
    sel = reqs[reqs["scheme"].isin(["https", "wss"]) & (reqs["ext_id"] != "baseline")]
    if not args.all_hosts:
        sel = sel[sel["label_final"].str.match(r"ext-|diff-only", na=False)]
    targets = targets_from_urls(sel["url"].dropna(), exclude_suffix=settings["testsite"]["domain"])

    df = scan_hosts(targets, proc / "tls_scan.parquet", force=args.force)
    print(f"tls_scan.parquet: {len(df)} hosts")


def _cache_keys(df: pd.DataFrame) -> set[str]:
    ports = df["port"].fillna(443).astype(int) if "port" in df else pd.Series(443, index=df.index)
    return {h if p == 443 else f"{h}:{p}" for h, p in zip(df["host"], ports)}


def scan_hosts(hosts, out_path, force: bool = False, progress=print) -> pd.DataFrame:
    """Scan targets ('host' or 'host:port') not already in the cache at out_path;
    returns the whole cache. Cached rows from before the chain/vulnerability
    columns existed are rescanned. `progress(msg)` is called per finished host."""
    old = pd.read_parquet(out_path) if out_path.exists() and not force else pd.DataFrame(columns=["host"])
    if len(old) and "cert_chain" not in old:
        old = old.iloc[0:0]  # scanned by an older version: no chain, no vulnerability checks
    elif len(old):
        # A completed row without a chain predates the chain columns.
        old = old[(old["scan_status"] != "COMPLETED") | old["cert_chain"].notna()]
    todo = [h for h in hosts if h not in _cache_keys(old)]
    progress(f"{len(hosts)} hosts, {len(todo)} to scan")

    rows, requests_ = [], []
    for target in todo:
        h, port = parse_target(target)
        try:
            requests_.append(ServerScanRequest(server_location=ServerNetworkLocation(hostname=h, port=port),
                                               scan_commands=COMMANDS))
        except ServerHostnameCouldNotBeResolved:
            rows.append({"host": h, "port": port, "scan_status": "DNS_ERROR"})
    if requests_:
        scanner = Scanner()
        scanner.queue_scans(requests_)
        for i, result in enumerate(scanner.get_results(), 1):
            try:
                rows.append(summarize(result))
            except Exception as e:  # one odd server shouldn't lose the whole scan
                rows.append({"host": result.server_location.hostname, "port": result.server_location.port,
                             "scan_status": "SUMMARY_ERROR", "error": repr(e)})
            progress(f"  [{i}/{len(requests_)}] {result.server_location.hostname} {result.scan_status.name}")

    df = pd.concat([old, pd.DataFrame(rows)], ignore_index=True) if rows else old
    out_path.parent.mkdir(parents=True, exist_ok=True)
    df.to_parquet(out_path, index=False)
    return df


if __name__ == "__main__":
    main()
