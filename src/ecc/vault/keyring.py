"""On-disk keyring: identities (private keys) and contacts (public keys).

Layout under the keyring directory::

    <home>/identities/<name>.key    private identity (JSON)
    <home>/contacts/<name>.pub      contact public key (JSON)

Private identities may be passphrase-protected: the private scalar is sealed
with AES-256-GCM under a key derived from the passphrase via scrypt.

Public keys are shared as a portable one-line string::

    eccvault1:<curve>:<sec1-compressed-hex>
"""

from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

from .. import keys
from .. import symmetric as sym
from ..curve import Curve, Point
from ..curves import get_curve

_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_SCRYPT_N, _SCRYPT_R, _SCRYPT_P = 2**14, 8, 1


class KeyringError(Exception):
    """Base class for keyring errors."""


class LockedIdentityError(KeyringError):
    """A passphrase is required (or was wrong) to unlock a private identity."""


@dataclass(frozen=True)
class Contact:
    name: str
    curve: Curve
    public: Point

    @property
    def fingerprint(self) -> str:
        return keys.fingerprint(self.public)


@dataclass(frozen=True)
class IdentityInfo:
    name: str
    curve_name: str
    fingerprint: str
    encrypted: bool


def default_home() -> Path:
    """Default keyring directory (``$ECC_VAULT_HOME`` or ``~/.ecc-vault``)."""
    env = os.environ.get("ECC_VAULT_HOME")
    return Path(env) if env else Path.home() / ".ecc-vault"


def _check_name(name: str) -> None:
    if not _NAME_RE.match(name):
        raise KeyringError(
            f"invalid name {name!r}: use letters, digits, '.', '_' or '-'"
        )


# --- portable public key encoding ---------------------------------------

def encode_public(public: Point) -> str:
    """Portable one-line encoding of a public key."""
    hexkey = keys.public_key_to_bytes(public, compressed=True).hex()
    return f"eccvault1:{public.curve.name}:{hexkey}"


def decode_public(text: str) -> Point:
    """Parse a portable public key string produced by :func:`encode_public`."""
    parts = "".join(text.split()).split(":")  # tolerate wrapped/whitespace paste
    if len(parts) != 3 or parts[0] != "eccvault1":
        raise KeyringError("not a valid eccvault1 public key string")
    _, curve_name, hexkey = parts
    curve = get_curve(curve_name)
    return keys.public_key_from_bytes(curve, bytes.fromhex(hexkey))


# --- passphrase sealing --------------------------------------------------

def _seal_private(private_bytes: bytes, passphrase: str) -> dict:
    salt = sym.random_bytes(sym.SALT_SIZE)
    key = Scrypt(salt=salt, length=sym.KEY_SIZE, n=_SCRYPT_N, r=_SCRYPT_R, p=_SCRYPT_P).derive(
        passphrase.encode()
    )
    nonce, ct = sym.aes_gcm_encrypt(key, private_bytes)
    return {
        "kdf": "scrypt",
        "n": _SCRYPT_N,
        "r": _SCRYPT_R,
        "p": _SCRYPT_P,
        "salt": salt.hex(),
        "nonce": nonce.hex(),
        "ct": ct.hex(),
    }


def _open_private(sealed: dict, passphrase: str) -> bytes:
    salt = bytes.fromhex(sealed["salt"])
    key = Scrypt(
        salt=salt, length=sym.KEY_SIZE, n=sealed["n"], r=sealed["r"], p=sealed["p"]
    ).derive(passphrase.encode())
    try:
        return sym.aes_gcm_decrypt(key, bytes.fromhex(sealed["nonce"]), bytes.fromhex(sealed["ct"]))
    except InvalidTag as exc:
        raise LockedIdentityError("wrong passphrase") from exc


# --- the keyring ---------------------------------------------------------

class Keyring:
    def __init__(self, home: Path | None = None) -> None:
        self.home = Path(home) if home is not None else default_home()
        self.identities_dir = self.home / "identities"
        self.contacts_dir = self.home / "contacts"
        self.identities_dir.mkdir(parents=True, exist_ok=True)
        self.contacts_dir.mkdir(parents=True, exist_ok=True)

    # identities ----------------------------------------------------------

    def _identity_path(self, name: str) -> Path:
        _check_name(name)
        return self.identities_dir / f"{name}.key"

    def create_identity(
        self, name: str, curve: Curve, passphrase: str | None = None
    ) -> IdentityInfo:
        path = self._identity_path(name)
        if path.exists():
            raise KeyringError(f"identity {name!r} already exists")
        kp = keys.generate_keypair(curve)
        priv_bytes = keys.private_key_to_bytes(curve, kp.private)
        record: dict = {
            "name": name,
            "curve": curve.name,
            "public": keys.public_key_to_bytes(kp.public, compressed=True).hex(),
            "fingerprint": keys.fingerprint(kp.public),
        }
        if passphrase:
            record["private_enc"] = _seal_private(priv_bytes, passphrase)
        else:
            record["private"] = priv_bytes.hex()
        path.write_text(json.dumps(record, indent=2))
        return IdentityInfo(name, curve.name, record["fingerprint"], bool(passphrase))

    def load_identity(self, name: str, passphrase: str | None = None) -> keys.KeyPair:
        path = self._identity_path(name)
        if not path.exists():
            raise KeyringError(f"no identity named {name!r}")
        record = json.loads(path.read_text())
        curve = get_curve(record["curve"])
        public = keys.public_key_from_bytes(curve, bytes.fromhex(record["public"]))
        if "private_enc" in record:
            if not passphrase:
                raise LockedIdentityError(f"identity {name!r} is passphrase-protected")
            priv_bytes = _open_private(record["private_enc"], passphrase)
        else:
            priv_bytes = bytes.fromhex(record["private"])
        private = keys.private_key_from_bytes(curve, priv_bytes)
        return keys.KeyPair(curve=curve, private=private, public=public)

    def list_identities(self) -> list[IdentityInfo]:
        out = []
        for path in sorted(self.identities_dir.glob("*.key")):
            record = json.loads(path.read_text())
            out.append(
                IdentityInfo(
                    name=record["name"],
                    curve_name=record["curve"],
                    fingerprint=record["fingerprint"],
                    encrypted="private_enc" in record,
                )
            )
        return out

    def identity_public(self, name: str) -> Point:
        path = self._identity_path(name)
        if not path.exists():
            raise KeyringError(f"no identity named {name!r}")
        record = json.loads(path.read_text())
        curve = get_curve(record["curve"])
        return keys.public_key_from_bytes(curve, bytes.fromhex(record["public"]))

    # contacts ------------------------------------------------------------

    def _contact_path(self, name: str) -> Path:
        _check_name(name)
        return self.contacts_dir / f"{name}.pub"

    def add_contact(self, name: str, public: Point) -> Contact:
        path = self._contact_path(name)
        record = {
            "name": name,
            "curve": public.curve.name,
            "public": keys.public_key_to_bytes(public, compressed=True).hex(),
            "fingerprint": keys.fingerprint(public),
        }
        path.write_text(json.dumps(record, indent=2))
        return Contact(name, public.curve, public)

    def import_contact(self, name: str, portable: str) -> Contact:
        return self.add_contact(name, decode_public(portable))

    def list_contacts(self) -> list[Contact]:
        out = []
        for path in sorted(self.contacts_dir.glob("*.pub")):
            record = json.loads(path.read_text())
            curve = get_curve(record["curve"])
            public = keys.public_key_from_bytes(curve, bytes.fromhex(record["public"]))
            out.append(Contact(record["name"], curve, public))
        return out

    def get_contact(self, name: str) -> Contact:
        path = self._contact_path(name)
        if not path.exists():
            raise KeyringError(f"no contact named {name!r}")
        record = json.loads(path.read_text())
        curve = get_curve(record["curve"])
        public = keys.public_key_from_bytes(curve, bytes.fromhex(record["public"]))
        return Contact(record["name"], curve, public)

    # resolution ----------------------------------------------------------

    def resolve_public(self, name: str) -> Point:
        """Resolve ``name`` to a public key: a contact, or an own identity."""
        if self._contact_path(name).exists():
            return self.get_contact(name).public
        if self._identity_path(name).exists():
            return self.identity_public(name)
        raise KeyringError(f"no contact or identity named {name!r}")

    def find_identity_for_fingerprints(
        self, fingerprints: list[str]
    ) -> str | None:
        """Return the name of an identity whose fingerprint is in the list."""
        for info in self.list_identities():
            if info.fingerprint in fingerprints:
                return info.name
        return None

    def name_for_fingerprint(self, fingerprint: str) -> str | None:
        """Friendly name for a fingerprint across identities and contacts."""
        for info in self.list_identities():
            if info.fingerprint == fingerprint:
                return info.name
        for contact in self.list_contacts():
            if contact.fingerprint == fingerprint:
                return contact.name
        return None
