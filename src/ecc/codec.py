from __future__ import annotations

from .curve import Curve, Point

def field_size(curve: Curve) -> int:
    return (curve.p.bit_length() + 7) // 8

def order_size(curve: Curve) -> int:
    return (curve.n.bit_length() + 7) // 8

def int_to_bytes(value: int, length: int) -> bytes:
    return value.to_bytes(length, "big")

def int_from_bytes(data: bytes) -> int:
    return int.from_bytes(data, "big")

def point_to_bytes(point: Point, *, compressed: bool = False) -> bytes:
    if point.is_infinity:
        return b"\x00"
    size = field_size(point.curve)
    x = int_to_bytes(point.x, size)
    if compressed:
        prefix = b"\x02" if point.y % 2 == 0 else b"\x03"
        return prefix + x
    return b"\x04" + x + int_to_bytes(point.y, size)

def point_from_bytes(curve: Curve, data: bytes) -> Point:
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
