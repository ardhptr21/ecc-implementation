import pytest

import ecdsa
import keys
from curves import P256, secp256k1, toy

@pytest.mark.parametrize("curve", [toy, P256, secp256k1])
def test_sign_verify_roundtrip(curve):
    kp = keys.generate_keypair(curve)
    msg = b"attack at dawn"
    sig = ecdsa.sign(curve, kp.private, msg)
    assert ecdsa.verify(kp.public, msg, sig)

def test_tampered_message_rejected():
    kp = keys.generate_keypair(P256)
    sig = ecdsa.sign(P256, kp.private, b"transfer $10")
    assert not ecdsa.verify(kp.public, b"transfer $9000", sig)

def test_tampered_signature_rejected():
    kp = keys.generate_keypair(P256)
    msg = b"hello"
    r, s = ecdsa.sign(P256, kp.private, msg)
    assert not ecdsa.verify(kp.public, msg, (r, (s + 1) % P256.n))

def test_wrong_key_rejected():
    signer = keys.generate_keypair(P256)
    other = keys.generate_keypair(P256)
    msg = b"hello"
    sig = ecdsa.sign(P256, signer.private, msg)
    assert not ecdsa.verify(other.public, msg, sig)

def test_infinity_public_key_rejected():
    msg = b"forge me"
    n = P256.n
    z = ecdsa.hash_message(msg, P256)
    s = 2
    u1 = (z * pow(s, -1, n)) % n
    r = (P256.G * u1).x % n
    assert r != 0
    assert not ecdsa.verify(P256.infinity, msg, (r, s))

def test_out_of_range_signature_rejected():
    kp = keys.generate_keypair(P256)
    assert not ecdsa.verify(kp.public, b"x", (0, 1))
    assert not ecdsa.verify(kp.public, b"x", (1, P256.n))

def test_signatures_use_fresh_nonce():
    kp = keys.generate_keypair(P256)
    msg = b"same message"
    assert ecdsa.sign(P256, kp.private, msg) != ecdsa.sign(P256, kp.private, msg)
