import getpass
import json
import os
from pathlib import Path

from .. import keys
from ..curves import P256, get_curve


class Identity:
    def __init__(self, name, keypair):
        self.name = name
        self.keypair = keypair

    @property
    def fingerprint(self):
        return keys.fingerprint(self.keypair.public)


def default_home():
    env = os.environ.get("ECC_VAULT_HOME")
    return Path(env) if env else Path.home() / ".ecc-vault"


def _default_name():
    try:
        return getpass.getuser()
    except Exception:
        return "me"


def load_or_create(home=None, name=None):
    home = Path(home) if home is not None else default_home()
    home.mkdir(parents=True, exist_ok=True)
    path = home / "identity.key"

    if path.exists():
        record = json.loads(path.read_text())
        curve = get_curve(record["curve"])
        private = keys.private_key_from_bytes(curve, bytes.fromhex(record["private"]))
        public = keys.derive_public_key(curve, private)
        kp = keys.KeyPair(curve=curve, private=private, public=public)
        if name and name != record.get("name"):
            record["name"] = name
            path.write_text(json.dumps(record, indent=2))
        return Identity(name or record.get("name") or _default_name(), kp)

    kp = keys.generate_keypair(P256)
    display = name or _default_name()
    record = {
        "name": display,
        "curve": kp.curve.name,
        "private": keys.private_key_to_bytes(kp.curve, kp.private).hex(),
        "public": keys.public_key_to_bytes(kp.public).hex(),
    }
    path.write_text(json.dumps(record, indent=2))
    return Identity(display, kp)
