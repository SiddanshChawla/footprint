"""LZString decompression (port of lz-string 1.5.0's _decompress, MIT).

Many extension telemetry SDKs compress payloads with LZString before sending
them, which hides identifiers from plain/base64 searches. Supports the
compressToBase64, compressToEncodedURIComponent, and compressToUTF16 variants.
All functions return None on invalid input instead of raising.
"""
from __future__ import annotations

from collections.abc import Callable

KEY_BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/="
KEY_URISAFE = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+-$"
_REV_BASE64 = {c: i for i, c in enumerate(KEY_BASE64)}
_REV_URISAFE = {c: i for i, c in enumerate(KEY_URISAFE)}
MAX_OUTPUT = 1_000_000


def _decompress(length: int, reset_value: int, get_next: Callable[[int], int]) -> str | None:
    dictionary: dict[int, str] = {0: "", 1: "", 2: ""}
    enlarge_in, dict_size, num_bits = 4, 4, 3
    result: list[str] = []
    out_len = 0
    val, position, index = get_next(0), reset_value, 1

    def read_bits(n: int) -> int:
        nonlocal val, position, index
        bits, power, maxpower = 0, 1, 1 << n
        while power != maxpower:
            resb = val & position
            position >>= 1
            if position == 0:
                position = reset_value
                val = get_next(index)
                index += 1
            if resb:
                bits |= power
            power <<= 1
        return bits

    first = read_bits(2)
    if first == 0:
        c = chr(read_bits(8))
    elif first == 1:
        c = chr(read_bits(16))
    else:
        return ""
    dictionary[3] = c
    w = c
    result.append(c)

    while True:
        if index > length:
            return ""
        code = read_bits(num_bits)
        if code in (0, 1):
            dictionary[dict_size] = chr(read_bits(8 if code == 0 else 16))
            dict_size += 1
            code = dict_size - 1
            enlarge_in -= 1
        elif code == 2:
            return "".join(result)
        if enlarge_in == 0:
            enlarge_in = 1 << num_bits
            num_bits += 1
        if code in dictionary and code > 2:
            entry = dictionary[code]
        elif code == dict_size:
            entry = w + w[0]
        else:
            return None
        result.append(entry)
        out_len += len(entry)
        if out_len > MAX_OUTPUT:
            return None
        dictionary[dict_size] = w + entry[0]
        dict_size += 1
        enlarge_in -= 1
        w = entry
        if enlarge_in == 0:
            enlarge_in = 1 << num_bits
            num_bits += 1


def _safe(fn: Callable[[], str | None]) -> str | None:
    try:
        return fn() or None
    except (ValueError, IndexError, OverflowError, RecursionError):
        return None


def decompress_from_base64(s: str) -> str | None:
    return _safe(lambda: _decompress(len(s), 32, lambda i: _REV_BASE64.get(s[i], 0) if i < len(s) else 0))


def decompress_from_uri(s: str) -> str | None:
    s = s.replace(" ", "+")
    return _safe(lambda: _decompress(len(s), 32, lambda i: _REV_URISAFE.get(s[i], 0) if i < len(s) else 0))


def decompress_from_utf16(s: str) -> str | None:
    return _safe(lambda: _decompress(len(s), 16384, lambda i: ord(s[i]) - 32 if i < len(s) else 0))
