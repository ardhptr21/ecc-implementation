"""End-to-end encrypted chat protocol (asyncio, no UI).

Two peers on the same network connect over TCP. The session key is derived by
*static* ECDH between their long-term identity keys:

    shared = ECDH(my_private, peer_public)
    session_key = HKDF-SHA256(shared, salt, info)

Both sides derive the same key from the same key material, so no key material
travels over the wire -- only public keys do. Each chat message is
ECDSA-signed by the sender, then AES-256-GCM encrypted under the session key,
so the receiver gets confidentiality (GCM) plus per-message authenticity
(ECDSA).

Framing on the wire: a 4-byte big-endian length prefix followed by that many
bytes. The handshake exchanges one JSON "hello" frame each way; afterwards
every frame is ``nonce || AES-GCM ciphertext``.

This is deliberately simple for teaching: static ECDH gives no forward secrecy,
and a man-in-the-middle who swaps public keys can establish split sessions --
which is exactly why the UI shows key fingerprints to confirm out-of-band.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
from dataclasses import dataclass

from .. import ecdh, ecdsa, keys
from .. import symmetric as sym
from ..curve import Point
from ..curves import get_curve

HELLO_VERSION = 1
CHAT_INFO = b"ecc-vault chat v1"


# --- wire framing --------------------------------------------------------

async def read_frame(reader: asyncio.StreamReader) -> bytes:
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    return await reader.readexactly(length)


async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(len(data).to_bytes(4, "big") + data)
    await writer.drain()


def _derive_session_key(my_pub: bytes, peer_pub: bytes, shared: bytes) -> bytes:
    """Deterministic, symmetric session key from both public keys + shared secret."""
    low, high = sorted((my_pub, peer_pub))
    transcript = hashlib.sha256(low + high).digest()
    salt = transcript[:16]
    info = CHAT_INFO + b"|" + transcript
    return sym.hkdf_sha256(shared, salt, info)


# --- session -------------------------------------------------------------

@dataclass
class ChatMessage:
    text: str
    sender_fingerprint: str
    signature_valid: bool
    mine: bool = False


class ChatSession:
    def __init__(
        self,
        identity: keys.KeyPair,
        peer_public: Point,
        session_key: bytes,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        self.identity = identity
        self.peer_public = peer_public
        self.session_key = session_key
        self._reader = reader
        self._writer = writer

    @property
    def peer_fingerprint(self) -> str:
        return keys.fingerprint(self.peer_public)

    @property
    def my_fingerprint(self) -> str:
        return keys.fingerprint(self.identity.public)

    @property
    def session_key_fingerprint(self) -> str:
        return hashlib.sha256(self.session_key).hexdigest()

    async def send_text(self, text: str, *, forge: bool = False) -> None:
        """Sign, encrypt and send a message. ``forge`` corrupts the signature."""
        curve = self.identity.curve
        r, s = ecdsa.sign(curve, self.identity.private, text.encode())
        if forge:
            s = (s + 1) % curve.n  # deliberately invalid signature, for demos
        payload = json.dumps({"text": text, "r": r, "s": s}).encode()
        nonce, ct = sym.aes_gcm_encrypt(self.session_key, payload)
        await write_frame(self._writer, nonce + ct)

    async def recv_message(self) -> ChatMessage:
        """Receive, decrypt and signature-check the next message."""
        frame = await read_frame(self._reader)
        nonce, ct = frame[: sym.NONCE_SIZE], frame[sym.NONCE_SIZE :]
        payload = sym.aes_gcm_decrypt(self.session_key, nonce, ct)
        obj = json.loads(payload)
        valid = ecdsa.verify(self.peer_public, obj["text"].encode(), (obj["r"], obj["s"]))
        return ChatMessage(obj["text"], self.peer_fingerprint, valid, mine=False)

    async def close(self) -> None:
        self._writer.close()
        try:
            await self._writer.wait_closed()
        except (OSError, asyncio.CancelledError):
            pass


# --- handshake / connection ---------------------------------------------

async def handshake(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: keys.KeyPair,
) -> ChatSession:
    """Exchange public keys and derive the shared session key."""
    my_pub = keys.public_key_to_bytes(identity.public, compressed=True)
    hello = json.dumps(
        {"version": HELLO_VERSION, "curve": identity.curve.name, "public": my_pub.hex()}
    ).encode()
    await write_frame(writer, hello)

    peer_hello = json.loads(await read_frame(reader))
    if peer_hello.get("version") != HELLO_VERSION:
        raise ValueError("incompatible chat protocol version")
    if peer_hello.get("curve") != identity.curve.name:
        raise ValueError(
            f"curve mismatch: peer uses {peer_hello.get('curve')}, we use {identity.curve.name}"
        )
    peer_pub = bytes.fromhex(peer_hello["public"])
    peer_public = keys.public_key_from_bytes(get_curve(peer_hello["curve"]), peer_pub)

    shared = ecdh.shared_secret_bytes(identity.private, peer_public)
    session_key = _derive_session_key(my_pub, peer_pub, shared)
    return ChatSession(identity, peer_public, session_key, reader, writer)


async def connect(host: str, port: int, identity: keys.KeyPair) -> ChatSession:
    """Connect to a listening peer and complete the handshake."""
    reader, writer = await asyncio.open_connection(host, port)
    return await handshake(reader, writer, identity)


async def accept_one(
    host: str, port: int, identity: keys.KeyPair
) -> tuple[ChatSession, asyncio.base_events.Server]:
    """Listen on ``host:port`` for a single peer and complete the handshake.

    Returns the session and the server object (close it when the chat ends).
    """
    loop = asyncio.get_running_loop()
    incoming: asyncio.Future = loop.create_future()

    async def on_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        if not incoming.done():
            incoming.set_result((reader, writer))

    server = await asyncio.start_server(on_client, host, port)
    reader, writer = await incoming
    session = await handshake(reader, writer, identity)
    return session, server
