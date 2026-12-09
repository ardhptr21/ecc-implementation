from __future__ import annotations

from . import codec
from .curve import Point

def shared_secret(private: int, peer_public: Point) -> int:
    S = peer_public * private
    if S.is_infinity:
        raise ValueError("ECDH produced the point at infinity")
    return S.x

def shared_secret_bytes(private: int, peer_public: Point) -> bytes:
    x = shared_secret(private, peer_public)
    return codec.int_to_bytes(x, codec.field_size(peer_public.curve))
