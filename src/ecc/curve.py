"""Elliptic-curve group arithmetic over a prime field.

Implements the short Weierstrass form:

    y^2 = x^3 + a*x + b   (mod p)

with the group operations used by all ECC protocols: point addition,
point doubling, and scalar multiplication. The point at infinity (the
group identity) is represented by ``None`` as the ``Point``'s coordinates.
"""

from __future__ import annotations

from dataclasses import dataclass

from .field import inverse_mod, sqrt_mod


@dataclass(frozen=True)
class Curve:
    """A short-Weierstrass elliptic curve over GF(p).

    Attributes:
        name: Human-readable curve name.
        p:    Prime modulus of the underlying field.
        a, b: Curve coefficients.
        Gx, Gy: Coordinates of the base (generator) point G.
        n:    Order of the base point G (a prime for the standard curves).
        h:    Cofactor.
    """

    name: str
    p: int
    a: int
    b: int
    Gx: int
    Gy: int
    n: int
    h: int = 1

    @property
    def G(self) -> "Point":
        """The base point of the curve."""
        return Point(self, self.Gx, self.Gy)

    @property
    def infinity(self) -> "Point":
        """The point at infinity (group identity)."""
        return Point(self, None, None)

    def is_on_curve(self, x: int | None, y: int | None) -> bool:
        """Return True if (x, y) satisfies the curve equation (or is infinity)."""
        if x is None and y is None:
            return True
        if x is None or y is None:
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0


class Point:
    """A point on an elliptic ``Curve``.

    Use ``x is None and y is None`` for the point at infinity. Instances are
    immutable; arithmetic returns new points.
    """

    __slots__ = ("curve", "x", "y")

    def __init__(self, curve: Curve, x: int | None, y: int | None) -> None:
        if not curve.is_on_curve(x, y):
            raise ValueError(f"({x}, {y}) is not on curve {curve.name}")
        self.curve = curve
        self.x = x
        self.y = y

    @property
    def is_infinity(self) -> bool:
        return self.x is None and self.y is None

    def __eq__(self, other: object) -> bool:
        if not isinstance(other, Point):
            return NotImplemented
        return (self.curve == other.curve and self.x == other.x
                and self.y == other.y)

    def __repr__(self) -> str:
        if self.is_infinity:
            return f"Point(infinity on {self.curve.name})"
        return f"Point(x={self.x:#x}, y={self.y:#x} on {self.curve.name})"

    def __neg__(self) -> "Point":
        """Return -P, the reflection of P across the x-axis."""
        if self.is_infinity:
            return self
        return Point(self.curve, self.x, (-self.y) % self.curve.p)

    def __add__(self, other: "Point") -> "Point":
        """Elliptic-curve point addition (the group operation)."""
        if self.curve != other.curve:
            raise ValueError("cannot add points on different curves")
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        p = self.curve.p
        if self.x == other.x and (self.y + other.y) % p == 0:
            # P + (-P) = O
            return self.curve.infinity

        if self == other:
            # Point doubling: slope = (3x^2 + a) / (2y)
            s = (3 * self.x * self.x + self.curve.a) * inverse_mod(2 * self.y, p) % p
        else:
            # Point addition: slope = (y2 - y1) / (x2 - x1)
            s = (other.y - self.y) * inverse_mod(other.x - self.x, p) % p

        rx = (s * s - self.x - other.x) % p
        ry = (s * (self.x - rx) - self.y) % p
        return Point(self.curve, rx, ry)

    def __mul__(self, k: int) -> "Point":
        """Scalar multiplication k*P via double-and-add (constant structure)."""
        if not isinstance(k, int):
            return NotImplemented
        if k % self.curve.n == 0 or self.is_infinity:
            return self.curve.infinity
        if k < 0:
            return (-self) * (-k)

        result = self.curve.infinity
        addend = self
        while k:
            if k & 1:
                result = result + addend
            addend = addend + addend
            k >>= 1
        return result

    __rmul__ = __mul__

    @classmethod
    def from_x(cls, curve: Curve, x: int, *, even: bool = True) -> "Point":
        """Recover a point from its x-coordinate (point decompression).

        ``even`` selects which of the two possible y values to return
        (by parity), mirroring SEC1 compressed-point encoding.
        """
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        y = sqrt_mod(rhs, curve.p)
        if (y % 2 == 0) != even:
            y = curve.p - y
        return cls(curve, x, y)
