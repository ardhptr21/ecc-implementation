"""Tests for ECDH key agreement (our implementation)."""

from __future__ import annotations

import pytest

from ecc import P256, secp256k1, toy
from ecc import ecdh, keys


@pytest.mark.parametrize("curve", [toy, P256, secp256k1])
def test_shared_secret_is_symmetric(curve):
    a = keys.generate_keypair(curve)
    b = keys.generate_keypair(curve)
    # d_A * Q_B == d_B * Q_A
    assert ecdh.shared_secret(a.private, b.public) == ecdh.shared_secret(
        b.private, a.public
    )


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_shared_secret_bytes_width(curve):
    a = keys.generate_keypair(curve)
    b = keys.generate_keypair(curve)
    secret = ecdh.shared_secret_bytes(a.private, b.public)
    assert len(secret) == (curve.p.bit_length() + 7) // 8
    assert secret == ecdh.shared_secret_bytes(b.private, a.public)


def test_distinct_pairs_differ():
    a = keys.generate_keypair(P256)
    b = keys.generate_keypair(P256)
    c = keys.generate_keypair(P256)
    assert ecdh.shared_secret(a.private, b.public) != ecdh.shared_secret(
        a.private, c.public
    )
