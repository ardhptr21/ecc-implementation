"""Standard named curves with their domain parameters.

Parameters taken from the SEC 2 / NIST FIPS 186-4 specifications.
"""

from __future__ import annotations

from .curve import Curve

# Bitcoin's curve. a = 0, b = 7.
secp256k1 = Curve(
    name="secp256k1",
    p=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F,
    a=0,
    b=7,
    Gx=0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
    Gy=0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8,
    n=0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141,
    h=1,
)

# NIST P-256 (a.k.a. secp256r1 / prime256v1).
P256 = Curve(
    name="P-256",
    p=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFF,
    a=0xFFFFFFFF00000001000000000000000000000000FFFFFFFFFFFFFFFFFFFFFFFC,
    b=0x5AC635D8AA3A93E7B3EBBD55769886BC651D06B0CC53B0F63BCE3C3E27D2604B,
    Gx=0x6B17D1F2E12C4247F8BCE6E563A440F277037D812DEB33A0F4A13945D898C296,
    Gy=0x4FE342E2FE1A7F9B8EE7EB4A7C0F9E162BCE33576B315ECECBB6406837BF51F5,
    n=0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551,
    h=1,
)

# A tiny toy curve for hand-checking and unit tests: y^2 = x^3 + 2x + 2 (mod 17).
# Base point (5, 1) has order 19.
toy = Curve(name="toy", p=17, a=2, b=2, Gx=5, Gy=1, n=19, h=1)

CURVES = {c.name: c for c in (secp256k1, P256, toy)}


def get_curve(name: str) -> Curve:
    """Look up a curve by name, e.g. ``get_curve("secp256k1")``."""
    try:
        return CURVES[name]
    except KeyError:
        raise ValueError(
            f"unknown curve {name!r}; available: {', '.join(CURVES)}"
        ) from None
