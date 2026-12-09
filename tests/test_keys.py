"""Tests for key generation and SEC1 serialization."""

from __future__ import annotations

import pytest

from ecc import P256, secp256k1, toy
from ecc import keys


@pytest.mark.parametrize("curve", [toy, P256, secp256k1])
def test_generated_key_in_range_and_on_curve(curve):
    kp = keys.generate_keypair(curve)
    assert 1 <= kp.private < curve.n
    assert curve.is_on_curve(kp.public.x, kp.public.y)
    # public == private * G
    assert kp.public == keys.derive_public_key(curve, kp.private)


def test_private_out_of_range_rejected():
    with pytest.raises(ValueError):
        keys.derive_public_key(P256, 0)
    with pytest.raises(ValueError):
        keys.derive_public_key(P256, P256.n)


@pytest.mark.parametrize("curve", [toy, P256, secp256k1])
@pytest.mark.parametrize("compressed", [True, False])
def test_public_key_sec1_roundtrip(curve, compressed):
    kp = keys.generate_keypair(curve)
    blob = keys.public_key_to_bytes(kp.public, compressed=compressed)
    assert keys.public_key_from_bytes(curve, blob) == kp.public


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_private_key_roundtrip(curve):
    kp = keys.generate_keypair(curve)
    blob = keys.private_key_to_bytes(curve, kp.private)
    assert keys.private_key_from_bytes(curve, blob) == kp.private


def test_fingerprint_is_stable_and_distinct():
    a = keys.generate_keypair(P256)
    b = keys.generate_keypair(P256)
    assert keys.fingerprint(a.public) == keys.fingerprint(a.public)
    assert keys.fingerprint(a.public) != keys.fingerprint(b.public)
    assert len(keys.fingerprint(a.public)) == 64  # SHA-256 hex
