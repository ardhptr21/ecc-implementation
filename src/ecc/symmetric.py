"""Symmetric primitives, delegated to the `cryptography` library.

This is the one module where a third-party library does the cryptography.
Everything elliptic-curve is our own code; AES-256-GCM, HKDF and SHA-256 are
standard, well-reviewed primitives that nobody should reimplement for a
course project, so we use the library for them.
"""

from __future__ import annotations

import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32  # AES-256
NONCE_SIZE = 12  # 96-bit GCM nonce (recommended)
SALT_SIZE = 16


def random_bytes(n: int) -> bytes:
    """Cryptographically secure random bytes."""
    return os.urandom(n)


def aes_gcm_encrypt(
    key: bytes, plaintext: bytes, aad: bytes | None = None
) -> tuple[bytes, bytes]:
    """Encrypt ``plaintext`` with AES-256-GCM.

    Returns ``(nonce, ciphertext)`` where ``ciphertext`` includes the 16-byte
    authentication tag appended by AESGCM.
    """
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_gcm_decrypt(
    key: bytes, nonce: bytes, ciphertext: bytes, aad: bytes | None = None
) -> bytes:
    """Decrypt and authenticate. Raises ``InvalidTag`` on tamper/wrong key."""
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def hkdf_sha256(
    secret: bytes, salt: bytes, info: bytes, length: int = KEY_SIZE
) -> bytes:
    """Derive ``length`` bytes of key material from ``secret`` via HKDF-SHA256."""
    return HKDF(
        algorithm=hashes.SHA256(), length=length, salt=salt, info=info
    ).derive(secret)
