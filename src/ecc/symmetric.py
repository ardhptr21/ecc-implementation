import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

KEY_SIZE = 32
NONCE_SIZE = 12
SALT_SIZE = 16


def random_bytes(n):
    return os.urandom(n)


def aes_gcm_encrypt(key, plaintext, aad=None):
    nonce = os.urandom(NONCE_SIZE)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, aad)
    return nonce, ciphertext


def aes_gcm_decrypt(key, nonce, ciphertext, aad=None):
    return AESGCM(key).decrypt(nonce, ciphertext, aad)


def hkdf_sha256(secret, salt, info, length=KEY_SIZE):
    return HKDF(algorithm=hashes.SHA256(), length=length, salt=salt, info=info).derive(secret)
