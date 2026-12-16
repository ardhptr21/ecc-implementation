import hashlib
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

P256 = ec.SECP256R1()
secp256k1 = ec.SECP256K1()

CURVES = {c.name: c for c in (P256, secp256k1)}

_ECDSA = ec.ECDSA(hashes.SHA256())


def get_curve(name):
    try:
        return CURVES[name]
    except KeyError:
        raise ValueError(
            f"unknown curve {name!r}; available: {', '.join(CURVES)}"
        ) from None


@dataclass(frozen=True)
class KeyPair:
    private: ec.EllipticCurvePrivateKey
    public: ec.EllipticCurvePublicKey

    @property
    def curve(self):
        return self.public.curve


def generate_keypair(curve):
    private = ec.generate_private_key(curve)
    return KeyPair(private=private, public=private.public_key())


def public_key_to_bytes(public, compressed=True):
    fmt = PublicFormat.CompressedPoint if compressed else PublicFormat.UncompressedPoint
    return public.public_bytes(Encoding.X962, fmt)


def public_key_from_bytes(curve, data):
    return ec.EllipticCurvePublicKey.from_encoded_point(curve, data)


def private_key_to_bytes(private):
    size = (private.curve.key_size + 7) // 8
    return private.private_numbers().private_value.to_bytes(size, "big")


def private_key_from_bytes(curve, data):
    return ec.derive_private_key(int.from_bytes(data, "big"), curve)


def fingerprint(public):
    raw = public_key_to_bytes(public, compressed=False)
    return hashlib.sha256(raw).hexdigest()


def shared_secret_bytes(private, peer_public):
    return private.exchange(ec.ECDH(), peer_public)


def sign(private, message):
    der = private.sign(message, _ECDSA)
    return decode_dss_signature(der)


def verify(public, message, signature):
    r, s = signature
    try:
        public.verify(encode_dss_signature(r, s), message, _ECDSA)
        return True
    except (InvalidSignature, ValueError):
        return False
