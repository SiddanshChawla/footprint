"""Grade the TLS/CA security of each host an extension talks to.

Inputs are rows from tls_scan.parquet (active sslyze scan) or certificate
chains Chrome received in native runs (NetLog). Each host gets a list of
findings and a letter grade:

  F  any critical finding: compromised/distrusted CA, recoverable private key,
     SSL 2.0, Heartbleed/ROBOT/CCS, untrusted or expired certificate,
     RSA < 2048 bits, SHA-1 signature
  C  any high finding: accepts SSL 3.0, RC4/NULL/EXPORT ciphers, CRIME, CA
     that Chrome distrusts for new certificates, Chrome negotiated TLS 1.0/1.1
  B  any medium finding: accepts TLS 1.0/1.1 or 3DES, no forward secrecy,
     CBC-only TLS 1.2, CA on the watchlist, no TLS_FALLBACK_SCSV, insecure
     renegotiation
  (Caps follow SSL Labs: protocols a server merely accepts, which Chrome never
  offers, cap lower than what Chrome actually negotiated.)
  A- only low findings: no TLS 1.3, no HSTS, very long certificate lifetime
  A  nothing found

TLS 1.2 itself is not insecure: with ECDHE and an AEAD cipher (GCM,
ChaCha20) it is still considered safe. It is only flagged when the server
offers weak TLS 1.2 ciphers or does not support TLS 1.3 at all (low).

Usage: .venv/bin/python -m analysis.tls_security    prints a per-host report
"""
from __future__ import annotations

import json
import warnings
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import pandas as pd
import yaml
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

from common.config import load_settings, path_setting
from common.weakkeys import weak_key_reason

SEVERITY_RANK = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
GRADE_FOR = {4: "F", 3: "C", 2: "B", 1: "A-", 0: "A"}
BROKEN_CIPHER_PARTS = ("RC4", "_DES_", "NULL", "EXPORT", "anon", "_MD5")
WATCHLIST = Path(__file__).resolve().parent.parent / "config" / "ca_watchlist.yaml"
MAX_LIFETIME_DAYS = 398   # CA/Browser Forum limit since 2020


@lru_cache(maxsize=1)
def load_watchlist(path: str = str(WATCHLIST)) -> list[dict]:
    p = Path(path)
    return (yaml.safe_load(p.read_text()) or []) if p.exists() else []


def _finding(severity: str, check: str, detail: str, **extra) -> dict:
    return {"severity": severity, "check": check, "detail": detail, **extra}


def _yes(v) -> bool:
    """True only for a real true value (None/NaN from missing scan results count as unknown)."""
    return v is not None and not (isinstance(v, float) and v != v) and bool(v)


def _no(v) -> bool:
    """True only for a real false value."""
    return v is not None and not (isinstance(v, float) and v != v) and not bool(v)


def _date(s) -> datetime | None:
    if not s:
        return None
    try:
        d = datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        return None
    return d if d.tzinfo else d.replace(tzinfo=timezone.utc)


def _chain(value) -> list[dict]:
    if isinstance(value, list):
        return value
    if isinstance(value, str) and value:
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return []
    return []


# --------------------------------------------------------------------------- certificate records
def _attr(name, oid):
    vals = name.get_attributes_for_oid(oid)
    return vals[0].value if vals else None


def cert_record(cert) -> dict:
    """Subject/issuer, key, signature hash, validity, and weak-key check for one certificate.
    Used for sslyze chains and for the chains Chrome received (NetLog)."""
    key = cert.public_key()
    try:
        weak = weak_key_reason(key)
    except Exception:  # an exotic key type shouldn't break the scan
        weak = None
    return {
        "subject_cn": _attr(cert.subject, NameOID.COMMON_NAME),
        "subject_org": _attr(cert.subject, NameOID.ORGANIZATION_NAME),
        "issuer_cn": _attr(cert.issuer, NameOID.COMMON_NAME),
        "issuer_org": _attr(cert.issuer, NameOID.ORGANIZATION_NAME),
        "key_type": "RSA" if isinstance(key, rsa.RSAPublicKey) else "EC" if isinstance(key, ec.EllipticCurvePublicKey) else type(key).__name__,
        "key_bits": getattr(key, "key_size", None),
        "curve": key.curve.name if isinstance(key, ec.EllipticCurvePublicKey) else None,
        "sig_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else None,
        "not_before": cert.not_valid_before_utc.isoformat(),
        "not_after": cert.not_valid_after_utc.isoformat(),
        "sha256": cert.fingerprint(hashes.SHA256()).hex(),
        "weak_key": weak,
    }


@lru_cache(maxsize=4096)
def chain_from_pems(pems: tuple[str, ...]) -> str | None:
    """JSON chain records for a PEM chain (leaf first); cached since sockets repeat chains."""
    out = []
    for pem in pems:
        try:
            with warnings.catch_warnings():  # e.g. badssl's negative serial numbers
                warnings.simplefilter("ignore")
                out.append(cert_record(x509.load_pem_x509_certificate(pem.encode())))
        except ValueError:
            continue
    return json.dumps(out) if out else None


# --------------------------------------------------------------------------- CA / chain
def chain_findings(chain: list[dict], watchlist: list[dict] | None = None, verified: bool = True) -> list[dict]:
    """Watchlist matches and per-certificate key/signature problems for one chain (leaf first).

    verified=False is for chains as a server sent them (NetLog): servers often append
    cross-sign certificates for old clients (e.g. DigiCert Global Root G2 signed by
    VeriSign G5) that Chrome never uses, so the top-of-chain ("root") watchlist rule and
    signature checks beyond the first intermediate only apply to verified chains."""
    watchlist = load_watchlist() if watchlist is None else watchlist
    out: list[dict] = []
    if not chain:
        return out
    leaf_nb = _date(chain[0].get("not_before"))
    # CA side only: every issuer, plus the subjects of non-leaf certificates. The leaf's
    # subject is the site owner (eMudhra's own site uses a Sectigo certificate).
    names = [str(c.get(f) or "") for c in chain for f in ("issuer_cn", "issuer_org")]
    names += [str(c.get(f) or "") for c in chain[1:] for f in ("subject_cn", "subject_org")]
    names_l = [n.lower() for n in names if n]
    top = chain[-1]
    root_l = [str(top.get(f) or "").lower() for f in ("issuer_org", "issuer_cn", "subject_org", "subject_cn")]

    for ca in watchlist:
        hit_any = any(t.lower() in n for t in ca.get("any", []) for n in names_l)
        hit_root = verified and any(t.lower() in n for t in ca.get("root", []) for n in root_l if n)
        if not (hit_any or hit_root):
            continue
        crit = [n for n in names if n and any(cn.lower() in n.lower() for cn in ca.get("critical_cn", []))]
        sev, why = ca.get("severity", "medium"), ca.get("note", "")
        cutoff = _date(ca.get("distrust_after"))
        if crit:
            sev, why = "critical", f"chain includes compromised certificate {crit[0]}. {why}"
        elif cutoff and leaf_nb and leaf_nb <= cutoff:
            sev = ca.get("severity_before", "low")
            why = f"issued before the {ca['distrust_after']} distrust cutoff. {why}"
        out.append(_finding(sev, "ca_watchlist", f"{ca['name']}: {why}".strip(), ca=ca["name"], source=ca.get("source")))

    for i, c in enumerate(chain):
        role = "leaf" if i == 0 else "intermediate" if i < len(chain) - 1 else "top of chain"
        who = c.get("subject_cn") or c.get("subject_org") or role
        if c.get("weak_key"):
            out.append(_finding("critical", "weak_key", f"{role} '{who}': {c['weak_key']}"))
        if c.get("key_type") == "RSA" and c.get("key_bits") and c["key_bits"] < 2048:
            out.append(_finding("critical", "short_key", f"{role} '{who}': RSA {c['key_bits']} bits (< 2048)"))
        if c.get("key_type") == "EC" and c.get("key_bits") and c["key_bits"] < 256:
            out.append(_finding("high", "short_key", f"{role} '{who}': EC {c['key_bits']} bits (< 256)"))
        # A trust anchor's self-signature isn't checked by browsers; every other signature is.
        self_signed = c.get("subject_cn") == c.get("issuer_cn") and c.get("subject_org") == c.get("issuer_org")
        if not (self_signed and i > 0) and (verified or i <= 1):
            if (c.get("sig_hash") or "").lower() in ("sha1", "md5"):
                out.append(_finding("critical", "weak_signature", f"{role} '{who}' is signed with {c['sig_hash'].upper()}"))
    return out


# --------------------------------------------------------------------------- active scan rows
def _trust_reason(err) -> str:
    """Plain-language version of an sslyze/cryptography path-validation error."""
    e = str(err or "").lower()
    if "not valid at validation time" in e or "expired" in e:
        return "a certificate in the chain is expired or not yet valid"
    if "hostname" in e or "subject alternative name" in e:
        return "certificate does not match the hostname"
    if "self" in e or "2.5.29.35" in e or "issuer" in e or "unable to get" in e or "no path" in e:
        return "chain does not lead to a trusted root (self-signed or unknown CA)"
    if not e:
        return "chain did not validate"
    return str(err).split(" (encountered")[0][:120]


def _ciphers(row: dict, ver: str) -> list[str]:
    v = row.get(f"ciphers_{ver}")
    return [c for c in str(v).split(",") if c] if isinstance(v, str) else []


def scan_findings(row: dict, watchlist: list[dict] | None = None, now: datetime | None = None) -> list[dict]:
    now = now or datetime.now(timezone.utc)
    out: list[dict] = []
    if row.get("scan_status") != "COMPLETED":
        return [_finding("info", "scan", f"not scanned: {row.get('scan_status') or 'unknown'}")]

    # Protocol versions (RFC 8996 deprecates TLS 1.0 and 1.1).
    if _yes(row.get("supports_ssl_2_0")):
        out.append(_finding("critical", "protocol", "accepts SSL 2.0 (broken, DROWN)"))
    if _yes(row.get("supports_ssl_3_0")):
        out.append(_finding("high", "protocol", "still accepts SSL 3.0 (broken, POODLE; Chrome never offers it)"))
    # The server still *accepting* TLS 1.0/1.1 or 3DES doesn't mean Chrome uses them (it
    # won't offer them), so these are medium, as SSL Labs caps them at B. What Chrome actually
    # negotiated is graded separately by negotiated_findings().
    old = [v for v, k in (("TLS 1.0", "supports_tls_1_0"), ("TLS 1.1", "supports_tls_1_1")) if _yes(row.get(k))]
    if old:
        out.append(_finding("medium", "protocol", f"still accepts {' and '.join(old)} (deprecated by RFC 8996)"))
    if _no(row.get("supports_tls_1_3")):
        out.append(_finding("low", "protocol", "no TLS 1.3 support (TLS 1.2 is still acceptable with ECDHE + AEAD)"))

    # Cipher suites.
    all_c = [c for v in ("ssl_3_0", "tls_1_0", "tls_1_1", "tls_1_2") for c in _ciphers(row, v)]
    broken = sorted({c for c in all_c if any(p in c for p in BROKEN_CIPHER_PARTS)})
    if broken:
        out.append(_finding("high", "cipher", f"accepts broken ciphers: {', '.join(broken[:4])}"
                            + (f" (+{len(broken) - 4} more)" if len(broken) > 4 else "")))
    tdes = sorted({c for c in all_c if "3DES" in c})
    if tdes:
        out.append(_finding("medium", "cipher", f"accepts 3DES ({len(tdes)} suite(s), SWEET32)"))
    no_fs = sorted({c for c in all_c if c.startswith("TLS_RSA_WITH")})
    if no_fs:
        out.append(_finding("medium", "cipher", f"{len(no_fs)} cipher(s) without forward secrecy (static RSA key exchange)"))
    t12 = _ciphers(row, "tls_1_2")
    if t12 and not any(("GCM" in c or "CHACHA20" in c or "CCM" in c) for c in t12):
        out.append(_finding("medium", "cipher", "TLS 1.2 offered only with CBC ciphers (no AEAD)"))

    # Known implementation vulnerabilities.
    if _yes(row.get("vuln_heartbleed")):
        out.append(_finding("critical", "vulnerability", "Heartbleed (CVE-2014-0160): server memory can leak keys"))
    if _yes(row.get("vuln_ccs_injection")):
        out.append(_finding("critical", "vulnerability", "OpenSSL CCS injection (CVE-2014-0224)"))
    robot = str(row.get("vuln_robot") or "")
    if robot.startswith("VULNERABLE"):
        out.append(_finding("critical", "vulnerability", f"ROBOT ({robot.lower().replace('_', ' ')}): RSA decryption oracle"))
    if _yes(row.get("supports_compression")):
        out.append(_finding("high", "vulnerability", "TLS compression enabled (CRIME)"))
    if _no(row.get("supports_secure_renegotiation")):
        out.append(_finding("medium", "vulnerability", "no secure renegotiation (RFC 5746)"))
    if _no(row.get("supports_fallback_scsv")) and old:
        out.append(_finding("medium", "vulnerability", "no TLS_FALLBACK_SCSV, so downgrade to old TLS is possible"))

    # Certificate validity and trust.
    if _no(row.get("cert_trusted")):
        out.append(_finding("critical", "trust", f"certificate not trusted: {_trust_reason(row.get('cert_validation_error'))}"))
    na = _date(row.get("cert_not_after"))
    if na and na < now:
        out.append(_finding("critical", "expiry", f"certificate expired on {na.date()}"))
    elif na and (na - now).days < 14:
        out.append(_finding("low", "expiry", f"certificate expires in {(na - now).days} days"))
    life = row.get("cert_lifetime_days")
    if _yes(life) and life > MAX_LIFETIME_DAYS:
        out.append(_finding("low", "lifetime", f"certificate valid for {int(life)} days (CA/B limit is {MAX_LIFETIME_DAYS})"))
    if not _yes(row.get("hsts_max_age")):
        out.append(_finding("low", "hsts", "no HSTS header, so first visits can be downgraded to HTTP"))

    out += chain_findings(_chain(row.get("cert_chain")), watchlist)
    return out


def grade(findings: list[dict]) -> str:
    worst = max((SEVERITY_RANK.get(f["severity"], 0) for f in findings), default=0)
    return GRADE_FOR[worst]


def assess_scan(scan: pd.DataFrame) -> pd.DataFrame:
    """One row per host: grade, finding counts, CA, and findings (list of dicts)."""
    rows = []
    for r in scan.to_dict("records"):
        fs = sorted(scan_findings(r), key=lambda f: -SEVERITY_RANK.get(f["severity"], 0))
        chain = _chain(r.get("cert_chain"))
        port = r.get("port")
        rows.append({
            "host": r["host"], "port": 443 if port is None or pd.isna(port) else int(port),
            "grade": grade(fs) if r.get("scan_status") == "COMPLETED" else "?",
            "ca": r.get("cert_issuer_org") or r.get("cert_issuer_cn"),
            "root_ca": r.get("cert_root_org"),
            "chain": " > ".join(c.get("subject_cn") or c.get("subject_org") or "?" for c in chain) or None,
            "n_critical": sum(f["severity"] == "critical" for f in fs),
            "n_high": sum(f["severity"] == "high" for f in fs),
            "n_medium": sum(f["severity"] == "medium" for f in fs),
            "watchlist": ",".join(sorted({f["ca"] for f in fs if f.get("ca")})) or None,
            "findings": fs,
        })
    return pd.DataFrame(rows)


# --------------------------------------------------------------------------- Chrome-negotiated (native runs)
def negotiated_findings(protocol: str | None, cipher: str | None) -> list[dict]:
    """Findings for what Chrome actually negotiated (CDP securityDetails / NetLog).
    Cipher names come in IANA (TLS_ECDHE_..._CBC_SHA) or OpenSSL (ECDHE-RSA-AES128-SHA) form."""
    out = []
    p = (protocol or "").upper()
    if "SSL" in p:
        out.append(_finding("critical", "protocol", f"Chrome negotiated {protocol}"))
    elif any(v in p for v in ("1.0", "1.1")) or p in ("TLS1", "TLSV1"):
        out.append(_finding("high", "protocol", f"Chrome negotiated {protocol}"))
    c = (cipher or "").upper()
    if any(x.upper() in c for x in BROKEN_CIPHER_PARTS) or "DES-CBC-" in c:
        out.append(_finding("high", "cipher", f"Chrome negotiated broken cipher {cipher}"))
    elif "3DES" in c or "DES-CBC3" in c:
        out.append(_finding("high", "cipher", f"Chrome negotiated 3DES ({cipher}, SWEET32)"))
    elif c and not any(x in c for x in ("GCM", "CHACHA20", "CCM")):
        out.append(_finding("medium", "cipher", f"Chrome negotiated CBC cipher {cipher}"))
    return out


def main() -> None:
    settings = load_settings()
    p = path_setting(settings, "data_processed") / "tls_scan.parquet"
    if not p.exists():
        print("no tls_scan.parquet yet; run `make tls` first")
        return
    a = assess_scan(pd.read_parquet(p))
    for r in a.sort_values("grade", ascending=False).to_dict("records"):
        print(f"{r['grade']:<3} {r['host']}:{r['port']}  CA={r['ca']}")
        for f in r["findings"]:
            if f["severity"] != "info":
                print(f"      [{f['severity']}] {f['detail']}")


if __name__ == "__main__":
    main()
