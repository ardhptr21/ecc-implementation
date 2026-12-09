"""Cross-validation of our EC math against the `cryptography` library.

These tests prove our from-scratch keygen, ECDH, and ECDSA interoperate with
a well-reviewed reference implementation.
"""

from __future__ import annotations

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.exceptions import InvalidSignature

from ecc import P256, secp256k1
from ecc import ecdh, ecdsa, keys
from ecc.curve import Curve, Point

_REF_CURVE = {P256.name: ec.SECP256R1, secp256k1.name: ec.SECP256K1}


def _ref_public(public: Point):
    numbers = ec.EllipticCurvePublicNumbers(
        public.x, public.y, _REF_CURVE[public.curve.name]()
    )
    return numbers.public_key()


def _ref_private(curve: Curve, kp: keys.KeyPair):
    pub_numbers = ec.EllipticCurvePublicNumbers(
        kp.public.x, kp.public.y, _REF_CURVE[curve.name]()
    )
    return ec.EllipticCurvePrivateNumbers(kp.private, pub_numbers).private_key()


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_ecdh_matches_reference(curve):
    a = keys.generate_keypair(curve)
    b = keys.generate_keypair(curve)
    ours = ecdh.shared_secret_bytes(a.private, b.public)
    theirs = _ref_private(curve, a).exchange(ec.ECDH(), _ref_public(b.public))
    assert ours == theirs


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_our_signature_verifies_in_reference(curve):
    kp = keys.generate_keypair(curve)
    msg = b"interoperability check"
    r, s = ecdsa.sign(curve, kp.private, msg)
    der = encode_dss_signature(r, s)
    # Raises InvalidSignature on failure; no exception means success.
    _ref_public(kp.public).verify(der, msg, ec.ECDSA(hashes.SHA256()))


@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_reference_signature_verifies_in_ours(curve):
    kp = keys.generate_keypair(curve)
    msg = b"interoperability check"
    der = _ref_private(curve, kp).sign(msg, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    assert ecdsa.verify(kp.public, msg, (r, s))


def test_reference_rejects_tampered_our_signature():
    kp = keys.generate_keypair(P256)
    r, s = ecdsa.sign(P256, kp.private, b"original")
    der = encode_dss_signature(r, s)
    with pytest.raises(InvalidSignature):
        _ref_public(kp.public).verify(der, b"tampered", ec.ECDSA(hashes.SHA256()))
