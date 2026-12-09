"""ecc - an educational elliptic-curve cryptography implementation.

Modules:
    field   - prime-field (modular) arithmetic helpers
    curve   - Curve + Point classes and group operations
    curves  - standard domain parameters (secp256k1, P-256, a toy curve)
    keys    - key-pair generation            (to implement)
    ecdh    - Diffie-Hellman key agreement   (to implement)
    ecdsa   - digital signatures             (to implement)
"""

from __future__ import annotations

from .curve import Curve, Point
from .curves import CURVES, P256, get_curve, secp256k1, toy
from .field import inverse_mod, is_quadratic_residue, sqrt_mod
from .keys import KeyPair, fingerprint, generate_keypair

__all__ = [
    "Curve",
    "Point",
    "CURVES",
    "P256",
    "secp256k1",
    "toy",
    "get_curve",
    "inverse_mod",
    "is_quadratic_residue",
    "sqrt_mod",
    "KeyPair",
    "generate_keypair",
    "fingerprint",
]

__version__ = "0.1.0"


def main() -> None:
    """Entry point: launch the ecc-vault CLI / TUI."""
    from .vault.cli import run

    run()


if __name__ == "__main__":
    main()
