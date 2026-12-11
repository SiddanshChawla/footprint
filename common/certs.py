"""Certificate helpers: test-site cert generation and Chrome SPKI pins."""
from __future__ import annotations

import base64
import datetime as dt
import hashlib
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID


def spki_hash_from_pem(pem_path: Path) -> str:
    """base64(sha256(SubjectPublicKeyInfo)), the format Chrome's
    --ignore-certificate-errors-spki-list expects."""
    cert = x509.load_pem_x509_certificate(Path(pem_path).read_bytes())
    spki = cert.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def ensure_testsite_cert(certs_dir: Path, domain: str) -> tuple[Path, Path]:
    """Self-signed cert for *.domain used by the local test server in native mode."""
    certs_dir.mkdir(parents=True, exist_ok=True)
    cert_path = certs_dir / "testsite.pem"
    key_path = certs_dir / "testsite.key"
    if cert_path.exists() and key_path.exists():
        return cert_path, key_path

    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, f"*.{domain}")])
    now = dt.datetime.now(dt.timezone.utc)
    cert = (
        x509.CertificateBuilder()
        .subject_name(name)
        .issuer_name(name)
        .public_key(key.public_key())
        .serial_number(x509.random_serial_number())
        .not_valid_before(now - dt.timedelta(days=1))
        .not_valid_after(now + dt.timedelta(days=365))
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(domain), x509.DNSName(f"*.{domain}")]),
            critical=False,
        )
        .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )
    cert_path.write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    key_path.write_bytes(
        key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    return cert_path, key_path


def mitm_ca_path(confdir: Path) -> Path:
    return Path(confdir).expanduser() / "mitmproxy-ca-cert.pem"
