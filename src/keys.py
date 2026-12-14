import hashlib
import secrets
from dataclasses import dataclass

import codec
from curve import Curve, Point


@dataclass(frozen=True)
class KeyPair:
    curve: Curve
    private: int
    public: Point


def generate_private_key(curve):
    return secrets.randbelow(curve.n - 1) + 1


def derive_public_key(curve, private):
    if not 1 <= private < curve.n:
        raise ValueError("private scalar out of range [1, n-1]")
    return curve.G * private


def generate_keypair(curve):
    d = generate_private_key(curve)
    return KeyPair(curve=curve, private=d, public=derive_public_key(curve, d))


def private_key_to_bytes(curve, private):
    return codec.int_to_bytes(private, codec.order_size(curve))


def private_key_from_bytes(curve, data):
    d = codec.int_from_bytes(data)
    if not 1 <= d < curve.n:
        raise ValueError("decoded private scalar out of range [1, n-1]")
    return d


def public_key_to_bytes(public, compressed=True):
    return codec.point_to_bytes(public, compressed=compressed)


def public_key_from_bytes(curve, data):
    point = codec.point_from_bytes(curve, data)
    if point.is_infinity:
        raise ValueError("public key cannot be the point at infinity")
    return point


def fingerprint(public):
    raw = codec.point_to_bytes(public, compressed=False)
    return hashlib.sha256(raw).hexdigest()


def short_fingerprint(public, groups=4):
    fp = fingerprint(public)
    return ":".join(fp[i : i + 4] for i in range(0, groups * 4, 4))
