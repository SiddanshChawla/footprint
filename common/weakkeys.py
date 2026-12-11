"""Cheap checks for catastrophically weak public keys in certificates.

The October 2026 eMudhra incident: eight P-384 intermediate CA certificates
were issued for keys whose private scalars were tiny integers (4, 56, 66, ...),
so anyone could recover the private key from the public certificate. We test
each EC key against k*G for small k, and each RSA key for a short modulus,
small prime factors, and close primes (Fermat).

Usage: weak_key_reason(cert.public_key()) -> str | None
"""
from __future__ import annotations

import math
from functools import lru_cache

from cryptography.hazmat.primitives.asymmetric import ec, rsa

# Field primes of the NIST curves (FIPS 186-4, D.1.2). Generators come from
# the cryptography library itself, so only p is hard-coded here.
CURVE_P = {
    "secp256r1": 2**256 - 2**224 + 2**192 + 2**96 - 1,
    "secp384r1": 2**384 - 2**128 - 2**96 + 2**32 - 1,
    "secp521r1": 2**521 - 1,
}
CURVES = {"secp256r1": ec.SECP256R1(), "secp384r1": ec.SECP384R1(), "secp521r1": ec.SECP521R1()}
SMALL_SCALAR_LIMIT = 2**16   # eMudhra's largest weak scalar was 237
SMALL_PRIME_LIMIT = 2**16
FERMAT_ROUNDS = 10_000


@lru_cache(maxsize=None)
def _small_multiples(curve: str, limit: int = SMALL_SCALAR_LIMIT) -> dict[int, int]:
    """x-coordinate of k*G -> k for k in [1, limit]. -k*G shares the x, so n-k is covered too."""
    p = CURVE_P[curve]
    g = ec.derive_private_key(1, CURVES[curve]).public_key().public_numbers()
    gx, gy = g.x, g.y
    out = {gx: 1}
    # 2G by doubling (a = -3 on all NIST prime curves), then repeated +G.
    lam = (3 * gx * gx - 3) * pow(2 * gy, -1, p) % p
    x = (lam * lam - 2 * gx) % p
    y = (lam * (gx - x) - gy) % p
    for k in range(2, limit + 1):
        out.setdefault(x, k)
        lam = (y - gy) * pow(x - gx, -1, p) % p
        nx = (lam * lam - x - gx) % p
        y = (lam * (x - nx) - y) % p
        x = nx
    return out


@lru_cache(maxsize=1)
def _small_primes(limit: int = SMALL_PRIME_LIMIT) -> list[int]:
    sieve = bytearray([1]) * (limit + 1)
    sieve[0:2] = b"\0\0"
    for i in range(2, int(limit**0.5) + 1):
        if sieve[i]:
            sieve[i * i::i] = bytearray(len(sieve[i * i::i]))
    return [i for i, v in enumerate(sieve) if v]


def _fermat_factor(n: int, rounds: int = FERMAT_ROUNDS) -> int | None:
    """A factor of n if its two primes are very close together, else None."""
    a = math.isqrt(n)
    if a * a < n:
        a += 1
    for _ in range(rounds):
        b2 = a * a - n
        b = math.isqrt(b2)
        if b * b == b2:
            return a - b
        a += 1
    return None


def weak_key_reason(key) -> str | None:
    """Why this public key is trivially breakable, or None if no check fired."""
    if isinstance(key, ec.EllipticCurvePublicKey):
        name = key.curve.name
        if name not in CURVE_P:
            return None
        k = _small_multiples(name).get(key.public_numbers().x)
        return f"EC private key is ±{k} (recoverable from the certificate)" if k else None
    if isinstance(key, rsa.RSAPublicKey):
        nums = key.public_numbers()
        n, e = nums.n, nums.e
        if e == 1:
            return "RSA public exponent is 1 (no encryption)"
        if n.bit_length() < 1024:
            return f"RSA modulus is only {n.bit_length()} bits (factorable)"
        for q in _small_primes():
            if n % q == 0:
                return f"RSA modulus has small factor {q}"
        q = _fermat_factor(n)
        if q and 1 < q < n:
            return "RSA primes are too close together (Fermat factorization)"
    return None
