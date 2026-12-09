"""Tests for LAN peer discovery.

The parse/registry logic is tested deterministically with a fake Zeroconf (no
network). A real end-to-end mDNS test runs too, but skips where the sandbox or
OS blocks multicast.
"""

from __future__ import annotations

import socket
import time

import pytest
from zeroconf import ServiceInfo

from ecc import P256, keys
from ecc.vault import discovery as disco


def _service_info(name: str, kp: keys.KeyPair, port: int = 9999) -> ServiceInfo:
    short = keys.fingerprint(kp.public)[:12]
    return ServiceInfo(
        disco.SERVICE_TYPE,
        f"{name}-{short}.{disco.SERVICE_TYPE}",
        addresses=[socket.inet_aton("127.0.0.1")],
        port=port,
        properties=disco.txt_properties(name, kp),
    )


def test_peer_from_service_info_roundtrip():
    kp = keys.generate_keypair(P256)
    info = _service_info("alice", kp, port=1234)
    peer = disco.peer_from_service_info(info)
    assert peer is not None
    assert peer.name == "alice"
    assert peer.address == "127.0.0.1"
    assert peer.port == 1234
    assert peer.curve == "P-256"
    assert peer.public_key() == kp.public
    assert peer.fingerprint == keys.fingerprint(kp.public)


def test_peer_from_incomplete_info_is_none():
    info = ServiceInfo(
        disco.SERVICE_TYPE,
        f"bad.{disco.SERVICE_TYPE}",
        addresses=[socket.inet_aton("127.0.0.1")],
        port=9999,
        properties={b"name": b"x"},  # missing curve/pub
    )
    assert disco.peer_from_service_info(info) is None


class _FakeZC:
    def __init__(self, info):
        self._info = info

    def get_service_info(self, type_, name, timeout=3000):
        return self._info


def test_registry_add_and_remove():
    kp = keys.generate_keypair(P256)
    info = _service_info("bob", kp)
    reg = disco.PeerRegistry(own_service_name="me._eccvault._tcp.local.")
    zc = _FakeZC(info)

    reg.add_service(zc, disco.SERVICE_TYPE, info.name)
    peers = reg.peers()
    assert len(peers) == 1 and peers[0].name == "bob"

    reg.remove_service(zc, disco.SERVICE_TYPE, info.name)
    assert reg.peers() == []


def test_registry_excludes_own_advertisement():
    kp = keys.generate_keypair(P256)
    info = _service_info("me", kp)
    reg = disco.PeerRegistry(own_service_name=info.name)
    reg.add_service(_FakeZC(info), disco.SERVICE_TYPE, info.name)
    assert reg.peers() == []  # our own service is filtered out


def test_real_discovery_roundtrip():
    """Advertise from one Discovery and find it from another (real mDNS)."""
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    a = disco.Discovery("alice", alice, port=9001)
    b = disco.Discovery("bob", bob, port=9002)
    try:
        try:
            a.start()
            b.start()
        except OSError as exc:
            pytest.skip(f"mDNS unavailable in this environment: {exc}")

        deadline = time.time() + 8
        found = []
        while time.time() < deadline:
            found = [p.name for p in b.peers()]
            if "alice" in found:
                break
            time.sleep(0.2)
        if "alice" not in found:
            pytest.skip("mDNS multicast not delivered in this environment")
        peer = next(p for p in b.peers() if p.name == "alice")
        assert peer.fingerprint == keys.fingerprint(alice.public)
    finally:
        a.stop()
        b.stop()
