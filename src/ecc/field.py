"""Finite field (prime field GF(p)) arithmetic helpers.

All elliptic-curve math in this project runs over a prime field, so the
operations we need are just modular arithmetic plus a modular inverse.
Python's built-in ``int`` is arbitrary precision, so we only need thin
helpers around ``%`` and the extended Euclidean algorithm.
"""

from __future__ import annotations


def inverse_mod(k: int, p: int) -> int:
    """Return the modular inverse of ``k`` modulo prime ``p``.

    That is, the integer ``x`` in ``[1, p)`` such that ``(k * x) % p == 1``.

    Uses Python's built-in ``pow(k, -1, p)`` (available since 3.8), which
    implements the extended Euclidean algorithm internally.
    """
    if k % p == 0:
        raise ZeroDivisionError("division by zero (k is a multiple of p)")
    return pow(k % p, -1, p)


def is_quadratic_residue(a: int, p: int) -> bool:
    """Return True if ``a`` is a quadratic residue mod prime ``p``.

    Uses Euler's criterion. Useful when recovering a point's y-coordinate
    from its x-coordinate (point decompression).
    """
    if a % p == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1


def sqrt_mod(a: int, p: int) -> int:
    """Return a square root of ``a`` modulo prime ``p`` (Tonelli-Shanks).

    Raises ``ValueError`` if ``a`` is not a quadratic residue. The other
    root is ``p - result``.
    """
    a %= p
    if a == 0:
        return 0
    if not is_quadratic_residue(a, p):
        raise ValueError(f"{a} is not a quadratic residue mod {p}")

    # Simple case: p % 4 == 3 (true for secp256k1 and P-256's field).
    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

    # General Tonelli-Shanks.
    q, s = p - 1, 0
    while q % 2 == 0:
        q //= 2
        s += 1
    z = 2
    while is_quadratic_residue(z, p):
        z += 1
    m, c, t, r = s, pow(z, q, p), pow(a, q, p), pow(a, (q + 1) // 2, p)
    while t != 1:
        i, tmp = 0, t
        while tmp != 1:
            tmp = (tmp * tmp) % p
            i += 1
        b = pow(c, 1 << (m - i - 1), p)
        m, c = i, (b * b) % p
        t, r = (t * c) % p, (r * b) % p
    return r
