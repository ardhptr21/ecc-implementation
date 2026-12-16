import pytest

import ecc
from ecc import P256, secp256k1


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_sign_verify_roundtrip(curve):
    kp = ecc.generate_keypair(curve)
    msg = b"attack at dawn"
    sig = ecc.sign(kp.private, msg)
    assert ecc.verify(kp.public, msg, sig)


def test_tampered_message_rejected():
    kp = ecc.generate_keypair(P256)
    sig = ecc.sign(kp.private, b"transfer $10")
    assert not ecc.verify(kp.public, b"transfer $9000", sig)


def test_tampered_signature_rejected():
    kp = ecc.generate_keypair(P256)
    msg = b"hello"
    r, s = ecc.sign(kp.private, msg)
    assert not ecc.verify(kp.public, msg, (r, s + 1))


def test_wrong_key_rejected():
    signer = ecc.generate_keypair(P256)
    other = ecc.generate_keypair(P256)
    msg = b"hello"
    sig = ecc.sign(signer.private, msg)
    assert not ecc.verify(other.public, msg, sig)


def test_out_of_range_signature_rejected():
    kp = ecc.generate_keypair(P256)
    assert not ecc.verify(kp.public, b"x", (0, 1))
    assert not ecc.verify(kp.public, b"x", (1, 0))


def test_signatures_use_fresh_nonce():
    kp = ecc.generate_keypair(P256)
    msg = b"same message"
    assert ecc.sign(kp.private, msg) != ecc.sign(kp.private, msg)
