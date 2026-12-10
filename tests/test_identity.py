from ecc import keys
from ecc.vault.identity import load_or_create


def test_creates_and_persists_identity(tmp_path):
    first = load_or_create(home=tmp_path, name="ardhi")
    assert first.name == "ardhi"
    assert (tmp_path / "identity.key").exists()

    again = load_or_create(home=tmp_path)
    assert again.name == "ardhi"
    assert again.keypair.private == first.keypair.private
    assert keys.fingerprint(again.keypair.public) == first.fingerprint


def test_rename_updates_stored_identity(tmp_path):
    load_or_create(home=tmp_path, name="old")
    renamed = load_or_create(home=tmp_path, name="new")
    assert renamed.name == "new"
    assert load_or_create(home=tmp_path).name == "new"
