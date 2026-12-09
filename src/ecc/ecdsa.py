"""ECDSA: Elliptic-Curve Digital Signature Algorithm.

Signing a message hash z with private key d on a curve of order n:

    1. pick a random k in [1, n-1]
    2. R = k*G ; r = R.x mod n        (restart if r == 0)
    3. s = k^-1 * (z + r*d) mod n      (restart if s == 0)
    signature = (r, s)

Verifying (r, s) against hash z and public key Q:

    1. check 1 <= r, s <= n-1
    2. u1 = z * s^-1 mod n ; u2 = r * s^-1 mod n
    3. R = u1*G + u2*Q
    4. valid iff R is not infinity and R.x mod n == r
"""

from __future__ import annotations

import hashlib
import secrets

from .curve import Curve, Point
from .field import inverse_mod


def hash_message(message: bytes, curve: Curve) -> int:
    """Hash ``message`` with SHA-256 and reduce to an integer mod n.

    Follows the FIPS 186-4 rule of taking the leftmost bits of the hash
    matching the bit length of n. For 256-bit-order curves (P-256,
    secp256k1) the full SHA-256 digest is used, matching how the
    `cryptography` library derives z internally.
    """
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    excess = z.bit_length() - curve.n.bit_length()
    if excess > 0:
        z >>= excess
    return z


def sign(curve: Curve, private: int, message: bytes) -> tuple[int, int]:
    """Sign ``message`` with ``private``; return the signature (r, s).

    Uses a fresh random nonce ``k`` for every signature. Reusing (or leaking)
    ``k`` across signatures exposes the private key -- see the course notes on
    the ECDSA nonce-reuse attack.
    """
    n = curve.n
    z = hash_message(message, curve)
    while True:
        k = secrets.randbelow(n - 1) + 1
        R = curve.G * k
        r = R.x % n
        if r == 0:
            continue
        s = (inverse_mod(k, n) * (z + r * private)) % n
        if s == 0:
            continue
        return (r, s)


def verify(public: Point, message: bytes, signature: tuple[int, int]) -> bool:
    """Verify ``signature`` on ``message`` against ``public``."""
    curve = public.curve
    n = curve.n
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    z = hash_message(message, curve)
    w = inverse_mod(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    R = curve.G * u1 + public * u2
    if R.is_infinity:
        return False
    return R.x % n == r
