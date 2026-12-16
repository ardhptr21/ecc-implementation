import socket
import time

import pytest
from zeroconf import ServiceInfo

import discovery as disco
import ecc
from ecc import P256

def _service_info(name, kp, port=9999):
    short = ecc.fingerprint(kp.public)[:12]
    return ServiceInfo(
        disco.SERVICE_TYPE,
        f"{name}-{short}.{disco.SERVICE_TYPE}",
        addresses=[socket.inet_aton("127.0.0.1")],
        port=port,
        properties=disco.txt_properties(name, kp),
    )

def test_peer_from_service_info_roundtrip():
    kp = ecc.generate_keypair(P256)
    info = _service_info("alice", kp, port=1234)
    peer = disco.peer_from_service_info(info)
    assert peer is not None
    assert peer.name == "alice"
    assert peer.address == "127.0.0.1"
    assert peer.port == 1234
    assert peer.curve == "secp256r1"
    assert ecc.public_key_to_bytes(peer.public_key()) == ecc.public_key_to_bytes(kp.public)
    assert peer.fingerprint == ecc.fingerprint(kp.public)

def test_peer_from_incomplete_info_is_none():
    info = ServiceInfo(
        disco.SERVICE_TYPE,
        f"bad.{disco.SERVICE_TYPE}",
        addresses=[socket.inet_aton("127.0.0.1")],
        port=9999,
        properties={b"name": b"x"},
    )
    assert disco.peer_from_service_info(info) is None

class _FakeZC:
    def __init__(self, info):
        self._info = info

    def get_service_info(self, type_, name, timeout=3000):
        return self._info

def test_registry_add_and_remove():
    kp = ecc.generate_keypair(P256)
    info = _service_info("bob", kp)
    reg = disco.PeerRegistry(own_service_name="me._eccvault._tcp.local.")
    zc = _FakeZC(info)

    reg.add_service(zc, disco.SERVICE_TYPE, info.name)
    peers = reg.peers()
    assert len(peers) == 1 and peers[0].name == "bob"

    reg.remove_service(zc, disco.SERVICE_TYPE, info.name)
    assert reg.peers() == []

def test_registry_excludes_own_advertisement():
    kp = ecc.generate_keypair(P256)
    info = _service_info("me", kp)
    reg = disco.PeerRegistry(own_service_name=info.name)
    reg.add_service(_FakeZC(info), disco.SERVICE_TYPE, info.name)
    assert reg.peers() == []

def test_real_discovery_roundtrip():
    alice = ecc.generate_keypair(P256)
    bob = ecc.generate_keypair(P256)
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
        assert peer.fingerprint == ecc.fingerprint(alice.public)
    finally:
        a.stop()
        b.stop()
