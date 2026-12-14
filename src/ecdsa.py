import hashlib
import secrets

from field import inverse_mod


def hash_message(message, curve):
    digest = hashlib.sha256(message).digest()
    z = int.from_bytes(digest, "big")
    excess = z.bit_length() - curve.n.bit_length()
    if excess > 0:
        z >>= excess
    return z


def sign(curve, private, message):
    n = curve.n
    z = hash_message(message, curve)
    while True:
        k = secrets.randbelow(n - 1) + 1
        R = curve.G * k
        r = R.x % n
        if r == 0:
            continue
        s = (inverse_mod(k, n) * (z + r * private)) % n
        if s == 0:
            continue
        return (r, s)


def verify(public, message, signature):
    if public.is_infinity:
        return False
    curve = public.curve
    n = curve.n
    r, s = signature
    if not (1 <= r < n and 1 <= s < n):
        return False

    z = hash_message(message, curve)
    w = inverse_mod(s, n)
    u1 = (z * w) % n
    u2 = (r * w) % n
    R = curve.G * u1 + public * u2
    if R.is_infinity:
        return False
    return R.x % n == r
