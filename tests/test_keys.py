import pytest

import ecc
from ecc import P256, secp256k1


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_keypair_curve_matches(curve):
    kp = ecc.generate_keypair(curve)
    assert kp.curve.name == curve.name


@pytest.mark.parametrize("curve", [P256, secp256k1])
@pytest.mark.parametrize("compressed", [True, False])
def test_public_key_sec1_roundtrip(curve, compressed):
    kp = ecc.generate_keypair(curve)
    blob = ecc.public_key_to_bytes(kp.public, compressed=compressed)
    restored = ecc.public_key_from_bytes(curve, blob)
    assert ecc.public_key_to_bytes(restored) == ecc.public_key_to_bytes(kp.public)


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_private_key_roundtrip(curve):
    kp = ecc.generate_keypair(curve)
    blob = ecc.private_key_to_bytes(kp.private)
    restored = ecc.private_key_from_bytes(curve, blob)
    assert ecc.private_key_to_bytes(restored) == blob


def test_fingerprint_is_stable_and_distinct():
    a = ecc.generate_keypair(P256)
    b = ecc.generate_keypair(P256)
    assert ecc.fingerprint(a.public) == ecc.fingerprint(a.public)
    assert ecc.fingerprint(a.public) != ecc.fingerprint(b.public)
    assert len(ecc.fingerprint(a.public)) == 64
