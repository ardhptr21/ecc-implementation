from . import codec


def shared_secret(private, peer_public):
    S = peer_public * private
    if S.is_infinity:
        raise ValueError("ECDH produced the point at infinity")
    return S.x


def shared_secret_bytes(private, peer_public):
    x = shared_secret(private, peer_public)
    return codec.int_to_bytes(x, codec.field_size(peer_public.curve))
