import pytest

import envelope
import keys
from curves import P256, secp256k1

def test_single_recipient_roundtrip():
    bob = keys.generate_keypair(P256)
    msg = b"the launch codes are 0000"
    blob = envelope.encrypt(P256, msg, [bob.public])
    assert envelope.decrypt(blob, bob) == msg

@pytest.mark.parametrize("curve", [P256, secp256k1])
def test_multi_recipient_each_can_decrypt(curve):
    alice = keys.generate_keypair(curve)
    bob = keys.generate_keypair(curve)
    carol = keys.generate_keypair(curve)
    msg = b"group secret"
    blob = envelope.encrypt(curve, msg, [alice.public, bob.public, carol.public])
    assert envelope.decrypt(blob, alice) == msg
    assert envelope.decrypt(blob, bob) == msg
    assert envelope.decrypt(blob, carol) == msg

def test_non_recipient_cannot_decrypt():
    bob = keys.generate_keypair(P256)
    eve = keys.generate_keypair(P256)
    blob = envelope.encrypt(P256, b"secret", [bob.public])
    with pytest.raises(envelope.NotARecipientError):
        envelope.decrypt(blob, eve)

def test_signed_envelope_verifies():
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    blob = envelope.encrypt(P256, b"signed content", [bob.public], signer=alice)
    valid, signer_pub = envelope.verify_signature(blob)
    assert valid
    assert keys.fingerprint(signer_pub) == keys.fingerprint(alice.public)
    assert envelope.decrypt(blob, bob) == b"signed content"

def test_unsigned_envelope_reports_no_signature():
    bob = keys.generate_keypair(P256)
    blob = envelope.encrypt(P256, b"x", [bob.public])
    valid, signer_pub = envelope.verify_signature(blob)
    assert valid is False and signer_pub is None

def test_tampered_body_fails_decryption():
    bob = keys.generate_keypair(P256)
    blob = bytearray(envelope.encrypt(P256, b"important", [bob.public]))
    blob[-1] ^= 0x01
    with pytest.raises(envelope.DecryptionError):
        envelope.decrypt(bytes(blob), bob)

def test_tampered_signed_body_fails_verification():
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    blob = bytearray(envelope.encrypt(P256, b"important", [bob.public], signer=alice))
    blob[-1] ^= 0x01
    valid, _ = envelope.verify_signature(bytes(blob))
    assert not valid

def test_inspect_summary():
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    carol = keys.generate_keypair(P256)
    blob = envelope.encrypt(P256, b"hello world", [bob.public, carol.public], signer=alice)
    info = envelope.inspect(blob)
    assert info.curve == "P-256"
    assert len(info.recipient_fingerprints) == 2
    assert set(info.recipient_fingerprints) == {
        keys.fingerprint(bob.public),
        keys.fingerprint(carol.public),
    }
    assert info.signed is True
    assert info.signature_valid is True
    assert info.signer_fingerprint == keys.fingerprint(alice.public)
    assert info.body_size > 0

def test_bad_magic_rejected():
    with pytest.raises(envelope.FormatError):
        envelope.inspect(b"not an envelope at all")

@pytest.mark.parametrize(
    "header",
    [b"{}", b"[1]", b'{"curve":"bogus","body_nonce":"00","recipients":[]}',
     b'{"curve":"P-256","body_nonce":"zz","recipients":[{"fingerprint":"x"}]}'],
)
def test_malformed_header_raises_vault_error(header):
    bob = keys.generate_keypair(P256)
    blob = envelope.MAGIC + len(header).to_bytes(4, "big") + header
    with pytest.raises(envelope.VaultError):
        envelope.decrypt(blob, bob)
