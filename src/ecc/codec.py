"""Byte <-> integer / point encoding (SEC1).

Serialization helpers shared by key handling and the vault envelope. Points
are encoded per SEC1:

    0x00                      point at infinity
    0x04 || X || Y            uncompressed  (1 + 2*size bytes)
    0x02/0x03 || X            compressed    (1 + size bytes); prefix gives y parity

where ``size`` is the field element byte length. Scalars (private keys,
shared-secret coordinates) are fixed-width big-endian integers.
"""

from __future__ import annotations

from .curve import Curve, Point


def field_size(curve: Curve) -> int:
    """Byte length of a field element on ``curve``."""
    return (curve.p.bit_length() + 7) // 8


def order_size(curve: Curve) -> int:
    """Byte length of a scalar modulo the base-point order ``n``."""
    return (curve.n.bit_length() + 7) // 8


def int_to_bytes(value: int, length: int) -> bytes:
    """Big-endian encode a non-negative integer to exactly ``length`` bytes."""
    return value.to_bytes(length, "big")


def int_from_bytes(data: bytes) -> int:
    """Decode big-endian bytes to an integer."""
    return int.from_bytes(data, "big")


def point_to_bytes(point: Point, *, compressed: bool = False) -> bytes:
    """Encode an elliptic-curve point per SEC1."""
    if point.is_infinity:
        return b"\x00"
    size = field_size(point.curve)
    x = int_to_bytes(point.x, size)
    if compressed:
        prefix = b"\x02" if point.y % 2 == 0 else b"\x03"
        return prefix + x
    return b"\x04" + x + int_to_bytes(point.y, size)


def point_from_bytes(curve: Curve, data: bytes) -> Point:
    """Decode a SEC1-encoded point on ``curve``."""
    if not data:
        raise ValueError("empty point encoding")
    size = field_size(curve)
    prefix = data[0]

    if prefix == 0x00:
        if len(data) != 1:
            raise ValueError("malformed infinity encoding")
        return curve.infinity

    if prefix == 0x04:
        if len(data) != 1 + 2 * size:
            raise ValueError("malformed uncompressed point")
        x = int_from_bytes(data[1 : 1 + size])
        y = int_from_bytes(data[1 + size :])
        return Point(curve, x, y)

    if prefix in (0x02, 0x03):
        if len(data) != 1 + size:
            raise ValueError("malformed compressed point")
        x = int_from_bytes(data[1:])
        return Point.from_x(curve, x, even=(prefix == 0x02))

    raise ValueError(f"unknown point prefix {prefix:#04x}")
