"""Tests for the elliptic-curve group arithmetic (the implemented core)."""

from __future__ import annotations

import pytest

from ecc import inverse_mod, secp256k1, toy
from ecc.curve import Point


def test_inverse_mod():
    assert (3 * inverse_mod(3, 17)) % 17 == 1


def test_base_point_on_curve():
    assert toy.is_on_curve(toy.Gx, toy.Gy)
    assert secp256k1.is_on_curve(secp256k1.Gx, secp256k1.Gy)


def test_identity_addition():
    G = toy.G
    assert G + toy.infinity == G
    assert toy.infinity + G == G


def test_point_plus_negative_is_infinity():
    G = toy.G
    assert (G + (-G)).is_infinity


def test_doubling_matches_addition():
    G = toy.G
    assert G + G == G * 2


def test_scalar_mul_reaches_infinity_at_order():
    # n * G == O for the base point of order n.
    assert (toy.G * toy.n).is_infinity


def test_distributivity():
    G = toy.G
    assert G * 3 == G + G + G


def test_known_toy_multiples():
    # Hand-verifiable multiples on y^2 = x^3 + 2x + 2 (mod 17), G = (5, 1).
    G = toy.G
    assert G * 2 == Point(toy, 6, 3)
    assert G * 3 == Point(toy, 10, 6)


def test_off_curve_point_rejected():
    with pytest.raises(ValueError):
        Point(toy, 5, 2)  # (5, 2) is not on the toy curve
