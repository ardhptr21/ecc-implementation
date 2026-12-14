import json
from dataclasses import dataclass

from cryptography.exceptions import InvalidTag

import codec
import ecdh
import ecdsa
import keys
import symmetric as sym
from curves import get_curve

MAGIC = b"ECCVAULT1"
VERSION = 1
HKDF_INFO = b"ecc-vault v1 key-wrap"


class VaultError(Exception):
    pass


class FormatError(VaultError):
    pass


class NotARecipientError(VaultError):
    pass


class DecryptionError(VaultError):
    pass


@dataclass(frozen=True)
class Inspection:
    curve: str
    version: int
    recipient_fingerprints: list
    body_size: int
    signed: bool
    signer_fingerprint: str | None
    signature_valid: bool | None


def _canonical(header):
    stripped = {k: v for k, v in header.items() if k != "signature"}
    return json.dumps(stripped, sort_keys=True, separators=(",", ":")).encode()


def _serialize(header, body):
    header_bytes = json.dumps(header, separators=(",", ":")).encode()
    return MAGIC + len(header_bytes).to_bytes(4, "big") + header_bytes + body


def _parse(blob):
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
    if not isinstance(header, dict):
        raise FormatError("envelope header is not a JSON object")
    return header, body


def encrypt(curve, plaintext, recipients, signer=None, log=None):
    emit = log or (lambda *_: None)
    if not recipients:
        raise VaultError("at least one recipient is required")

    dek = sym.random_bytes(sym.KEY_SIZE)
    emit(f"DEK: fresh {sym.KEY_SIZE * 8}-bit AES data key generated")
    body_nonce, body_ct = sym.aes_gcm_encrypt(dek, plaintext)
    emit(
        f"body: AES-256-GCM encrypted {len(plaintext)} -> {len(body_ct)} bytes "
        f"(nonce {body_nonce[:6].hex()}..)"
    )

    recipient_blocks = []
    for pub in recipients:
        fp = keys.fingerprint(pub)
        emit(f"recipient {fp[:16]}..:")
        eph = keys.generate_private_key(curve)
        eph_pub = keys.derive_public_key(curve, eph)
        emit(f"  ephemeral key E = e*G ({codec.point_to_bytes(eph_pub, compressed=True)[:6].hex()}..)")
        shared = ecdh.shared_secret_bytes(eph, pub)
        emit(f"  ECDH shared secret x(e*Q) = {shared[:10].hex()}..")
        salt = sym.random_bytes(sym.SALT_SIZE)
        kek = sym.hkdf_sha256(shared, salt, HKDF_INFO)
        emit(f"  HKDF-SHA256 -> KEK {kek[:8].hex()}.. (salt {salt[:6].hex()}..)")
        wrap_nonce, wrapped = sym.aes_gcm_encrypt(kek, dek)
        emit("  DEK wrapped with AES-256-GCM under the KEK")
        recipient_blocks.append(
            {
                "fingerprint": fp,
                "ephemeral": codec.point_to_bytes(eph_pub, compressed=True).hex(),
                "salt": salt.hex(),
                "wrap_nonce": wrap_nonce.hex(),
                "wrapped_key": wrapped.hex(),
            }
        )

    header = {
        "version": VERSION,
        "curve": curve.name,
        "body_nonce": body_nonce.hex(),
        "recipients": recipient_blocks,
    }

    if signer is not None:
        signed_data = _canonical(header) + body_ct
        r, s = ecdsa.sign(curve, signer.private, signed_data)
        header["signature"] = {
            "signer_public": codec.point_to_bytes(signer.public, compressed=True).hex(),
            "r": r,
            "s": s,
        }
        emit(
            "signed with ECDSA over SHA-256(header || ciphertext): "
            f"r={format(r, 'x')[:8]}.. s={format(s, 'x')[:8]}.."
        )

    blob = _serialize(header, body_ct)
    emit(f"envelope assembled: {len(blob)} bytes total")
    return blob


def decrypt(blob, identity, log=None):
    emit = log or (lambda *_: None)
    header, body_ct = _parse(blob)
    try:
        curve = get_curve(header["curve"])
        recipients = header["recipients"]
        body_nonce = bytes.fromhex(header["body_nonce"])
        my_fp = keys.fingerprint(identity.public)
        emit(
            f"envelope: curve {header['curve']}, {len(recipients)} recipient(s), "
            f"{'signed' if 'signature' in header else 'unsigned'}"
        )
        block = next((r for r in recipients if r["fingerprint"] == my_fp), None)
    except (KeyError, TypeError, ValueError) as exc:
        raise FormatError(f"malformed envelope header: {exc}") from exc

    if block is None:
        raise NotARecipientError("this identity is not a recipient of the envelope")
    emit(f"matched my recipient block ({my_fp[:16]}..)")

    try:
        eph_pub = codec.point_from_bytes(curve, bytes.fromhex(block["ephemeral"]))
        shared = ecdh.shared_secret_bytes(identity.private, eph_pub)
        emit(f"ECDH shared secret x(d*E) = {shared[:10].hex()}..  (matches sender)")
        kek = sym.hkdf_sha256(shared, bytes.fromhex(block["salt"]), HKDF_INFO)
        emit(f"HKDF-SHA256 -> KEK {kek[:8].hex()}..")
        dek = sym.aes_gcm_decrypt(
            kek, bytes.fromhex(block["wrap_nonce"]), bytes.fromhex(block["wrapped_key"])
        )
        emit("DEK unwrapped; decrypting body with AES-256-GCM")
        plaintext = sym.aes_gcm_decrypt(dek, body_nonce, body_ct)
        emit(f"body decrypted: {len(plaintext)} bytes recovered")
        return plaintext
    except InvalidTag as exc:
        raise DecryptionError("authentication failed (wrong key or tampered)") from exc
    except (KeyError, TypeError, ValueError) as exc:
        raise FormatError(f"malformed recipient block: {exc}") from exc


def verify_signature(blob):
    header, body_ct = _parse(blob)
    sig = header.get("signature")
    if sig is None:
        return False, None
    try:
        curve = get_curve(header["curve"])
        signer_public = codec.point_from_bytes(curve, bytes.fromhex(sig["signer_public"]))
        r, s = sig["r"], sig["s"]
        if not (isinstance(r, int) and isinstance(s, int)):
            raise ValueError("signature r/s must be integers")
    except (KeyError, TypeError, ValueError) as exc:
        raise FormatError(f"malformed signature block: {exc}") from exc
    signed_data = _canonical(header) + body_ct
    valid = ecdsa.verify(signer_public, signed_data, (r, s))
    return valid, signer_public


def inspect(blob):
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
