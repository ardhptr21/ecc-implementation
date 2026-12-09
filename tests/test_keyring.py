"""Tests for the on-disk keyring."""

from __future__ import annotations

import pytest

from ecc import P256, keys
from ecc.vault import keyring as kr


@pytest.fixture
def ring(tmp_path):
    return kr.Keyring(home=tmp_path)


def test_create_and_load_identity(ring):
    info = ring.create_identity("alice", P256)
    assert info.name == "alice"
    assert info.encrypted is False
    kp = ring.load_identity("alice")
    assert keys.fingerprint(kp.public) == info.fingerprint
    assert kp.public == keys.derive_public_key(P256, kp.private)


def test_duplicate_identity_rejected(ring):
    ring.create_identity("alice", P256)
    with pytest.raises(kr.KeyringError):
        ring.create_identity("alice", P256)


def test_passphrase_protected_identity(ring):
    ring.create_identity("bob", P256, passphrase="hunter2")
    with pytest.raises(kr.LockedIdentityError):
        ring.load_identity("bob")  # no passphrase
    with pytest.raises(kr.LockedIdentityError):
        ring.load_identity("bob", passphrase="wrong")
    kp = ring.load_identity("bob", passphrase="hunter2")
    assert kp.public == ring.identity_public("bob")


def test_list_identities(ring):
    ring.create_identity("alice", P256)
    ring.create_identity("bob", P256, passphrase="pw")
    names = {i.name: i for i in ring.list_identities()}
    assert set(names) == {"alice", "bob"}
    assert names["bob"].encrypted is True
    assert names["alice"].encrypted is False


def test_public_key_portable_roundtrip():
    kp = keys.generate_keypair(P256)
    text = kr.encode_public(kp.public)
    assert text.startswith("eccvault1:P-256:")
    assert kr.decode_public(text) == kp.public


def test_import_and_resolve_contact(ring):
    external = keys.generate_keypair(P256)
    ring.import_contact("carol", kr.encode_public(external.public))
    contact = ring.get_contact("carol")
    assert contact.public == external.public
    assert ring.resolve_public("carol") == external.public


def test_resolve_identity_public(ring):
    ring.create_identity("alice", P256)
    assert ring.resolve_public("alice") == ring.identity_public("alice")


def test_resolve_unknown_raises(ring):
    with pytest.raises(kr.KeyringError):
        ring.resolve_public("nobody")


def test_find_identity_for_fingerprints(ring):
    ring.create_identity("alice", P256)
    fp = ring.identity_public("alice")
    fingerprint = keys.fingerprint(fp)
    assert ring.find_identity_for_fingerprints([fingerprint]) == "alice"
    assert ring.find_identity_for_fingerprints(["deadbeef"]) is None


def test_name_for_fingerprint(ring):
    ring.create_identity("alice", P256)
    external = keys.generate_keypair(P256)
    ring.import_contact("carol", kr.encode_public(external.public))
    assert ring.name_for_fingerprint(keys.fingerprint(external.public)) == "carol"
    assert ring.name_for_fingerprint(
        keys.fingerprint(ring.identity_public("alice"))
    ) == "alice"


def test_invalid_name_rejected(ring):
    with pytest.raises(kr.KeyringError):
        ring.create_identity("../escape", P256)
