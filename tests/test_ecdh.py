import pytest

import ecc
from ecc import P256, secp256k1


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_shared_secret_is_symmetric(curve):
    a = ecc.generate_keypair(curve)
    b = ecc.generate_keypair(curve)
    assert ecc.shared_secret_bytes(a.private, b.public) == ecc.shared_secret_bytes(
        b.private, a.public
    )


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_shared_secret_width(curve):
    a = ecc.generate_keypair(curve)
    b = ecc.generate_keypair(curve)
    secret = ecc.shared_secret_bytes(a.private, b.public)
    assert len(secret) == (curve.key_size + 7) // 8


def test_distinct_pairs_differ():
    a = ecc.generate_keypair(P256)
    b = ecc.generate_keypair(P256)
    c = ecc.generate_keypair(P256)
    assert ecc.shared_secret_bytes(a.private, b.public) != ecc.shared_secret_bytes(
        a.private, c.public
    )
