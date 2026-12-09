"""Hybrid ECIES encryption and the ``.ecc`` envelope format.

Encryption uses the multi-recipient "age/PGP" pattern:

  1. A random 32-byte Data Encryption Key (DEK) encrypts the file body once
     with AES-256-GCM.
  2. For each recipient, the DEK is wrapped with a Key Encryption Key (KEK)
     derived from an *ephemeral* ECDH exchange with that recipient's public
     key, run through HKDF-SHA256.
  3. The sender may optionally ECDSA-sign the envelope for authenticity.

On-disk layout::

    MAGIC(9) | header_len(4, big-endian) | header(JSON, utf-8) | body(AES-GCM ct)

All binary fields inside the JSON header are hex-encoded. The ECDSA signature
covers the canonical header (with the ``signature`` field removed) concatenated
with the body ciphertext, so it authenticates both the metadata and the data.
"""

from __future__ import annotations

import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

from .. import codec, ecdsa, keys
from .. import symmetric as sym
from .. import ecdh
from ..curve import Curve, Point
from ..curves import get_curve

MAGIC = b"ECCVAULT1"
VERSION = 1
HKDF_INFO = b"ecc-vault v1 key-wrap"


class VaultError(Exception):
    """Base class for envelope errors."""


class FormatError(VaultError):
    """The data is not a well-formed .ecc envelope."""


class NotARecipientError(VaultError):
    """The given identity is not among the envelope's recipients."""


class DecryptionError(VaultError):
    """Authenticated decryption failed (wrong key or tampered data)."""


@dataclass(frozen=True)
class Inspection:
    """Human-readable summary of an envelope (no private key required)."""

    curve: str
    version: int
    recipient_fingerprints: list[str]
    body_size: int
    signed: bool
    signer_fingerprint: str | None
    signature_valid: bool | None


# --- helpers -------------------------------------------------------------

def _canonical(header: dict) -> bytes:
    """Deterministic JSON bytes of a header with the signature removed."""
    stripped = {k: v for k, v in header.items() if k != "signature"}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":")).encode()


def _serialize(header: dict, body: bytes) -> bytes:
    header_bytes = json.dumps(header, separators=(",", ":")).encode()
    return (
        MAGIC
        + len(header_bytes).to_bytes(4, "big")
        + header_bytes
        + body
    )


def _parse(blob: bytes) -> tuple[dict, bytes]:
    if blob[: len(MAGIC)] != MAGIC:
        raise FormatError("not an ecc-vault envelope (bad magic)")
    offset = len(MAGIC)
    if len(blob) < offset + 4:
        raise FormatError("truncated envelope")
    header_len = int.from_bytes(blob[offset : offset + 4], "big")
    offset += 4
    header_bytes = blob[offset : offset + header_len]
    if len(header_bytes) != header_len:
        raise FormatError("truncated header")
    body = blob[offset + header_len :]
    try:
        header = json.loads(header_bytes)
    except json.JSONDecodeError as exc:
        raise FormatError(f"invalid header JSON: {exc}") from exc
    return header, body


# --- public API ----------------------------------------------------------

def encrypt(
    curve: Curve,
    plaintext: bytes,
    recipients: list[Point],
    signer: keys.KeyPair | None = None,
) -> bytes:
    """Encrypt ``plaintext`` to one or more recipient public keys.

    If ``signer`` is given, the envelope is ECDSA-signed by that key pair.
    """
    if not recipients:
        raise VaultError("at least one recipient is required")

    dek = sym.random_bytes(sym.KEY_SIZE)
    body_nonce, body_ct = sym.aes_gcm_encrypt(dek, plaintext)

    recipient_blocks = []
    for pub in recipients:
        eph = keys.generate_private_key(curve)
        eph_pub = keys.derive_public_key(curve, eph)
        shared = ecdh.shared_secret_bytes(eph, pub)
        salt = sym.random_bytes(sym.SALT_SIZE)
        kek = sym.hkdf_sha256(shared, salt, HKDF_INFO)
        wrap_nonce, wrapped = sym.aes_gcm_encrypt(kek, dek)
        recipient_blocks.append(
            {
                "fingerprint": keys.fingerprint(pub),
                "ephemeral": codec.point_to_bytes(eph_pub, compressed=True).hex(),
                "salt": salt.hex(),
                "wrap_nonce": wrap_nonce.hex(),
                "wrapped_key": wrapped.hex(),
            }
        )

    header: dict = {
        "version": VERSION,
        "curve": curve.name,
        "body_nonce": body_nonce.hex(),
        "recipients": recipient_blocks,
    }

    if signer is not None:
        signed_data = _canonical(header) + body_ct
        r, s = ecdsa.sign(curve, signer.private, signed_data)
        header["signature"] = {
            "signer_public": codec.point_to_bytes(
                signer.public, compressed=True
            ).hex(),
            "r": r,
            "s": s,
        }

    return _serialize(header, body_ct)


def decrypt(blob: bytes, identity: keys.KeyPair) -> bytes:
    """Decrypt an envelope with ``identity``'s key pair.

    Raises ``NotARecipientError`` if the identity is not a recipient, or
    ``DecryptionError`` if authentication fails.
    """
    header, body_ct = _parse(blob)
    curve = get_curve(header["curve"])
    my_fp = keys.fingerprint(identity.public)

    block = next(
        (r for r in header["recipients"] if r["fingerprint"] == my_fp), None
    )
    if block is None:
        raise NotARecipientError("this identity is not a recipient of the envelope")

    eph_pub = codec.point_from_bytes(curve, bytes.fromhex(block["ephemeral"]))
    shared = ecdh.shared_secret_bytes(identity.private, eph_pub)
    kek = sym.hkdf_sha256(shared, bytes.fromhex(block["salt"]), HKDF_INFO)
    try:
        dek = sym.aes_gcm_decrypt(
            kek, bytes.fromhex(block["wrap_nonce"]), bytes.fromhex(block["wrapped_key"])
        )
        return sym.aes_gcm_decrypt(dek, bytes.fromhex(header["body_nonce"]), body_ct)
    except InvalidTag as exc:
        raise DecryptionError("authentication failed (wrong key or tampered)") from exc


def verify_signature(blob: bytes) -> tuple[bool, Point | None]:
    """Verify the envelope's ECDSA signature, if present.

    Returns ``(valid, signer_public)``. ``(False, None)`` when unsigned.
    The signer's public key is embedded in the envelope; the caller decides
    whether that key is trusted (by matching its fingerprint against a keyring).
    """
    header, body_ct = _parse(blob)
    sig = header.get("signature")
    if sig is None:
        return False, None
    curve = get_curve(header["curve"])
    signer_public = codec.point_from_bytes(curve, bytes.fromhex(sig["signer_public"]))
    signed_data = _canonical(header) + body_ct
    valid = ecdsa.verify(signer_public, signed_data, (sig["r"], sig["s"]))
    return valid, signer_public


def inspect(blob: bytes) -> Inspection:
    """Summarize an envelope without needing any private key."""
    header, body_ct = _parse(blob)
    sig = header.get("signature")
    signed = sig is not None
    signer_fp = None
    sig_valid = None
    if signed:
        valid, signer_public = verify_signature(blob)
        sig_valid = valid
        if signer_public is not None:
            signer_fp = keys.fingerprint(signer_public)
    return Inspection(
        curve=header["curve"],
        version=header.get("version", 0),
        recipient_fingerprints=[r["fingerprint"] for r in header["recipients"]],
        body_size=len(body_ct),
        signed=signed,
        signer_fingerprint=signer_fp,
        signature_valid=sig_valid,
    )
