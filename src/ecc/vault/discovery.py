"""LAN peer discovery via mDNS / DNS-SD (zeroconf).

Each running instance advertises an ``_eccvault._tcp`` service carrying its
display name, port and public key, and browses for everyone else advertising
the same service. This is the same mechanism AirPlay and Chromecast use to
find each other on a local network, so no IP addresses need to be typed.

The public key travels in the advertisement, so a discovered peer can be shown
as *verified* (its fingerprint matches a known contact) or *new* before you
connect. mDNS records are unauthenticated, so fingerprint confirmation still
matters — discovery is convenience, not trust.

zeroconf runs its own background thread and calls the registry's listener
methods from it; the registry is lock-guarded and the UI polls ``peers()``, so
no cross-thread UI calls are needed.
"""

from __future__ import annotations

import socket
import threading
from dataclasses import dataclass

from zeroconf import ServiceBrowser, ServiceInfo, ServiceListener, Zeroconf

from .. import keys
from ..curve import Point
from ..curves import get_curve

SERVICE_TYPE = "_eccvault._tcp.local."


@dataclass(frozen=True)
class Peer:
    name: str
    address: str
    port: int
    curve: str
    public_hex: str

    def public_key(self) -> Point:
        return keys.public_key_from_bytes(get_curve(self.curve), bytes.fromhex(self.public_hex))

    @property
    def fingerprint(self) -> str:
        return keys.fingerprint(self.public_key())


def local_ip() -> str:
    """Best-effort primary LAN IPv4 address."""
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        s.connect(("8.8.8.8", 80))
        return s.getsockname()[0]
    except OSError:
        return "127.0.0.1"
    finally:
        s.close()


def txt_properties(name: str, identity: keys.KeyPair) -> dict[bytes, bytes]:
    return {
        b"name": name.encode(),
        b"curve": identity.curve.name.encode(),
        b"pub": keys.public_key_to_bytes(identity.public, compressed=True).hex().encode(),
    }


def peer_from_service_info(info: ServiceInfo) -> Peer | None:
    """Parse a zeroconf ServiceInfo into a Peer, or None if it is incomplete."""
    addresses = info.parsed_addresses()
    if not addresses:
        return None
    props = info.properties or {}
    name = props.get(b"name")
    curve = props.get(b"curve")
    pub = props.get(b"pub")
    if not (name and curve and pub):
        return None
    try:
        return Peer(
            name=name.decode(),
            address=addresses[0],
            port=info.port or 0,
            curve=curve.decode(),
            public_hex=pub.decode(),
        )
    except (UnicodeDecodeError, ValueError):
        return None


class PeerRegistry(ServiceListener):
    """Thread-safe set of discovered peers, excluding our own advertisement."""

    def __init__(self, own_service_name: str | None = None) -> None:
        self._peers: dict[str, Peer] = {}
        self._lock = threading.Lock()
        self.own_service_name = own_service_name

    def _resolve(self, zc: Zeroconf, type_: str, name: str) -> None:
        if name == self.own_service_name:
            return
        info = zc.get_service_info(type_, name, timeout=3000)
        if info is None:
            return
        peer = peer_from_service_info(info)
        if peer is not None:
            with self._lock:
                self._peers[name] = peer

    def add_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def update_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        self._resolve(zc, type_, name)

    def remove_service(self, zc: Zeroconf, type_: str, name: str) -> None:
        with self._lock:
            self._peers.pop(name, None)

    def peers(self) -> list[Peer]:
        with self._lock:
            return sorted(self._peers.values(), key=lambda p: p.name.lower())


class Discovery:
    """Advertise this instance and browse for peers on the LAN."""

    def __init__(self, name: str, identity: keys.KeyPair, port: int) -> None:
        self.name = name
        self.identity = identity
        self.port = port
        self._zc: Zeroconf | None = None
        self._browser: ServiceBrowser | None = None
        self._registry: PeerRegistry | None = None
        self._info: ServiceInfo | None = None

    def start(self) -> None:
        short_fp = keys.fingerprint(self.identity.public)[:12]
        instance = f"{self.name}-{short_fp}"
        service_name = f"{instance}.{SERVICE_TYPE}"
        self._info = ServiceInfo(
            SERVICE_TYPE,
            service_name,
            addresses=[socket.inet_aton(local_ip())],
            port=self.port,
            properties=txt_properties(self.name, self.identity),
            server=f"eccvault-{short_fp}.local.",
        )
        self._zc = Zeroconf()
        self._zc.register_service(self._info)
        self._registry = PeerRegistry(own_service_name=service_name)
        self._browser = ServiceBrowser(self._zc, SERVICE_TYPE, self._registry)

    def peers(self) -> list[Peer]:
        return self._registry.peers() if self._registry else []

    def stop(self) -> None:
        try:
            if self._browser is not None:
                self._browser.cancel()
            if self._zc is not None:
                if self._info is not None:
                    self._zc.unregister_service(self._info)
                self._zc.close()
        except Exception:  # noqa: BLE001 - teardown best-effort
            pass
        finally:
            self._zc = None
            self._browser = None
            self._registry = None
