from __future__ import annotations

def inverse_mod(k: int, p: int) -> int:
    if k % p == 0:
        raise ZeroDivisionError("division by zero (k is a multiple of p)")
    return pow(k % p, -1, p)

def is_quadratic_residue(a: int, p: int) -> bool:
    if a % p == 0:
        return True
    return pow(a, (p - 1) // 2, p) == 1

def sqrt_mod(a: int, p: int) -> int:
    a %= p
    if a == 0:
        return 0
    if not is_quadratic_residue(a, p):
        raise ValueError(f"{a} is not a quadratic residue mod {p}")

    if p % 4 == 3:
        return pow(a, (p + 1) // 4, p)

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
