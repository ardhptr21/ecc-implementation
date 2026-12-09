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
    from .vault.cli import run

    run()

if __name__ == "__main__":
    main()
