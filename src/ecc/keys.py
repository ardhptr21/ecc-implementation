"""Key generation and serialization for ECC.

A private key is a random scalar d in [1, n-1]. The matching public key is
the point Q = d*G, where G is the curve's base point.
"""

from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from . import codec
from .curve import Curve, Point


@dataclass(frozen=True)
class KeyPair:
    curve: Curve
    private: int  # scalar d in [1, n-1]
    public: Point  # Q = d * G


def generate_private_key(curve: Curve) -> int:
    """Return a cryptographically random private scalar in [1, n-1]."""
    return secrets.randbelow(curve.n - 1) + 1


def derive_public_key(curve: Curve, private: int) -> Point:
    """Return the public point Q = private * G."""
    if not 1 <= private < curve.n:
        raise ValueError("private scalar out of range [1, n-1]")
    return curve.G * private


def generate_keypair(curve: Curve) -> KeyPair:
    """Generate a fresh (private, public) key pair on ``curve``."""
    d = generate_private_key(curve)
    return KeyPair(curve=curve, private=d, public=derive_public_key(curve, d))


# --- serialization -------------------------------------------------------

def private_key_to_bytes(curve: Curve, private: int) -> bytes:
    """Fixed-width big-endian encoding of a private scalar."""
    return codec.int_to_bytes(private, codec.order_size(curve))


def private_key_from_bytes(curve: Curve, data: bytes) -> int:
    """Decode a private scalar and validate its range."""
    d = codec.int_from_bytes(data)
    if not 1 <= d < curve.n:
        raise ValueError("decoded private scalar out of range [1, n-1]")
    return d


def public_key_to_bytes(public: Point, *, compressed: bool = True) -> bytes:
    """SEC1 encoding of a public point (compressed by default)."""
    return codec.point_to_bytes(public, compressed=compressed)


def public_key_from_bytes(curve: Curve, data: bytes) -> Point:
    """Decode a SEC1-encoded public point on ``curve``."""
    return codec.point_from_bytes(curve, data)


def fingerprint(public: Point) -> str:
    """SHA-256 fingerprint of a public key, as lowercase hex.

    Computed over the uncompressed SEC1 encoding so it is independent of
    whether the key is stored compressed.
    """
    raw = codec.point_to_bytes(public, compressed=False)
    return hashlib.sha256(raw).hexdigest()


def short_fingerprint(public: Point, groups: int = 4) -> str:
    """A short, human-friendly fingerprint like ``9f2a:3c11:...``."""
    fp = fingerprint(public)
    return ":".join(fp[i : i + 4] for i in range(0, groups * 4, 4))
