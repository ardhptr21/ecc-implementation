from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass

from . import codec
from .curve import Curve, Point

@dataclass(frozen=True)
class KeyPair:
    curve: Curve
    private: int
    public: Point

def generate_private_key(curve: Curve) -> int:
    return secrets.randbelow(curve.n - 1) + 1

def derive_public_key(curve: Curve, private: int) -> Point:
    if not 1 <= private < curve.n:
        raise ValueError("private scalar out of range [1, n-1]")
    return curve.G * private

def generate_keypair(curve: Curve) -> KeyPair:
    d = generate_private_key(curve)
    return KeyPair(curve=curve, private=d, public=derive_public_key(curve, d))

def private_key_to_bytes(curve: Curve, private: int) -> bytes:
    return codec.int_to_bytes(private, codec.order_size(curve))

def private_key_from_bytes(curve: Curve, data: bytes) -> int:
    d = codec.int_from_bytes(data)
    if not 1 <= d < curve.n:
        raise ValueError("decoded private scalar out of range [1, n-1]")
    return d

def public_key_to_bytes(public: Point, *, compressed: bool = True) -> bytes:
    return codec.point_to_bytes(public, compressed=compressed)

def public_key_from_bytes(curve: Curve, data: bytes) -> Point:
    return codec.point_from_bytes(curve, data)

def fingerprint(public: Point) -> str:
    raw = codec.point_to_bytes(public, compressed=False)
    return hashlib.sha256(raw).hexdigest()

def short_fingerprint(public: Point, groups: int = 4) -> str:
    fp = fingerprint(public)
    return ":".join(fp[i : i + 4] for i in range(0, groups * 4, 4))
