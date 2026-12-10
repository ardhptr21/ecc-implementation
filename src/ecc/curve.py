from dataclasses import dataclass

from .field import inverse_mod, sqrt_mod


@dataclass(frozen=True)
class Curve:
    name: str
    p: int
    a: int
    b: int
    Gx: int
    Gy: int
    n: int
    h: int = 1

    @property
    def G(self):
        return Point(self, self.Gx, self.Gy)

    @property
    def infinity(self):
        return Point(self, None, None)

    def is_on_curve(self, x, y):
        if x is None and y is None:
            return True
        if x is None or y is None:
            return False
        return (y * y - (x * x * x + self.a * x + self.b)) % self.p == 0


class Point:
    __slots__ = ("curve", "x", "y")

    def __init__(self, curve, x, y):
        if not curve.is_on_curve(x, y):
            raise ValueError(f"({x}, {y}) is not on curve {curve.name}")
        self.curve = curve
        self.x = x
        self.y = y

    @property
    def is_infinity(self):
        return self.x is None and self.y is None

    def __eq__(self, other):
        if not isinstance(other, Point):
            return NotImplemented
        return (self.curve == other.curve and self.x == other.x
                and self.y == other.y)

    def __repr__(self):
        if self.is_infinity:
            return f"Point(infinity on {self.curve.name})"
        return f"Point(x={self.x:#x}, y={self.y:#x} on {self.curve.name})"

    def __neg__(self):
        if self.is_infinity:
            return self
        return Point(self.curve, self.x, (-self.y) % self.curve.p)

    def __add__(self, other):
        if self.curve != other.curve:
            raise ValueError("cannot add points on different curves")
        if self.is_infinity:
            return other
        if other.is_infinity:
            return self

        p = self.curve.p
        if self.x == other.x and (self.y + other.y) % p == 0:
            return self.curve.infinity

        if self == other:
            s = (3 * self.x * self.x + self.curve.a) * inverse_mod(2 * self.y, p) % p
        else:
            s = (other.y - self.y) * inverse_mod(other.x - self.x, p) % p

        rx = (s * s - self.x - other.x) % p
        ry = (s * (self.x - rx) - self.y) % p
        return Point(self.curve, rx, ry)

    def __mul__(self, k):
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
    def from_x(cls, curve, x, even=True):
        rhs = (x * x * x + curve.a * x + curve.b) % curve.p
        y = sqrt_mod(rhs, curve.p)
        if (y % 2 == 0) != even:
            y = curve.p - y
        return cls(curve, x, y)
