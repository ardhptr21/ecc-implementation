"""ECDH: Elliptic-Curve Diffie-Hellman key agreement.

Two parties, Alice (d_A, Q_A) and Bob (d_B, Q_B), each compute a shared
secret point:

    S = d_A * Q_B = d_B * Q_A = (d_A * d_B) * G

The shared secret is usually the x-coordinate of S, run through a KDF
before use as a symmetric key.
"""

from __future__ import annotations

from . import codec
from .curve import Point


def shared_secret(private: int, peer_public: Point) -> int:
    """Return the x-coordinate of the shared point ``private * peer_public``.

    Raises ``ValueError`` if the result is the point at infinity (which would
    happen for a degenerate/invalid peer key).
    """
    S = peer_public * private
    if S.is_infinity:
        raise ValueError("ECDH produced the point at infinity")
    return S.x


def shared_secret_bytes(private: int, peer_public: Point) -> bytes:
    """Fixed-width big-endian encoding of the ECDH shared x-coordinate.

    This is the raw secret fed into a KDF; matches the output of the
    `cryptography` library's ``exchange(ECDH())``.
    """
    x = shared_secret(private, peer_public)
    return codec.int_to_bytes(x, codec.field_size(peer_public.curve))
