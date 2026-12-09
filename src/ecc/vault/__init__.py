"""ecc.vault - the encrypted file vault built on the ECC core.

Public surface:
    envelope - hybrid ECIES encryption and the .ecc file format
    keyring  - on-disk identities and contacts
"""

from __future__ import annotations

from .envelope import (
    DecryptionError,
    FormatError,
    Inspection,
    NotARecipientError,
    VaultError,
    decrypt,
    encrypt,
    inspect,
    verify_signature,
)

__all__ = [
    "encrypt",
    "decrypt",
    "inspect",
    "verify_signature",
    "Inspection",
    "VaultError",
    "FormatError",
    "NotARecipientError",
    "DecryptionError",
]
