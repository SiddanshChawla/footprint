"""CRX3 parsing and extension ID helpers.

CRX3 layout: b"Cr24" | uint32 version (3) | uint32 header_len | header (protobuf
CrxFileHeader) | zip archive. We read the public key from the header so we can
put it in manifest.json as "key"; that makes the unpacked extension load with
its real Chrome Web Store ID, which attribution relies on (chrome-extension://<id>).
"""
from __future__ import annotations

import base64
import hashlib
import struct


def extension_id_from_pubkey(der: bytes) -> str:
    """Chrome extension ID: first 16 bytes of sha256(pubkey), hex mapped 0-f -> a-p."""
    h = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in h)


def _read_varint(buf: bytes, i: int) -> tuple[int, int]:
    shift = result = 0
    while True:
        b = buf[i]
        i += 1
        result |= (b & 0x7F) << shift
        if not b & 0x80:
            return result, i
        shift += 7


def _parse_fields(buf: bytes) -> list[tuple[int, bytes | int]]:
    """Minimal protobuf decoder: returns (field_number, value) pairs."""
    out, i = [], 0
    while i < len(buf):
        key, i = _read_varint(buf, i)
        field, wire = key >> 3, key & 7
        if wire == 0:
            val, i = _read_varint(buf, i)
        elif wire == 2:
            ln, i = _read_varint(buf, i)
            val, i = buf[i : i + ln], i + ln
        elif wire == 1:
            val, i = buf[i : i + 8], i + 8
        elif wire == 5:
            val, i = buf[i : i + 4], i + 4
        else:
            raise ValueError(f"unsupported protobuf wire type {wire}")
        out.append((field, val))
    return out


def parse_crx(data: bytes) -> tuple[str, str, bytes]:
    """Return (extension_id, base64_public_key, zip_bytes) for a CRX3 file."""
    if data[:4] != b"Cr24":
        raise ValueError("not a CRX file")
    version, header_len = struct.unpack("<II", data[4:12])
    if version != 3:
        raise ValueError(f"unsupported CRX version {version}")
    header = data[12 : 12 + header_len]
    zip_bytes = data[12 + header_len :]

    keys: list[bytes] = []
    crx_id: bytes | None = None
    for field, val in _parse_fields(header):
        if field in (2, 3):  # sha256_with_rsa / sha256_with_ecdsa AsymmetricKeyProof
            for f2, v2 in _parse_fields(val):
                if f2 == 1:
                    keys.append(v2)
        elif field == 10000:  # signed_header_data -> SignedData{crx_id=1}
            for f2, v2 in _parse_fields(val):
                if f2 == 1:
                    crx_id = v2

    for key in keys:
        if crx_id is None or hashlib.sha256(key).digest()[:16] == crx_id:
            return extension_id_from_pubkey(key), base64.b64encode(key).decode(), zip_bytes
    raise ValueError("no public key in CRX header matches crx_id")
