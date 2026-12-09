"""Encrypted file transfer over the LAN ("drop").

A Snapdrop-style flow: pick a peer discovered on the network and send a file to
it. The file is encrypted to the peer's public key with the existing hybrid
ECIES envelope (and signed by the sender), then streamed over TCP. The receiver
decrypts it with its private key, verifies the signature, and saves it.

Wire format: a single length-prefixed frame carrying the ``.ecc`` envelope,
then a small JSON acknowledgement back. The filename travels *inside* the
encrypted payload, so it is confidential too.
"""

from __future__ import annotations

import asyncio
import json
import os
from dataclasses import dataclass
from pathlib import Path

from .. import keys
from ..curve import Point
from . import envelope


async def read_frame(reader: asyncio.StreamReader) -> bytes:
    """Read one length-prefixed frame (4-byte big-endian length + body)."""
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    return await reader.readexactly(length)


async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
    """Write one length-prefixed frame."""
    writer.write(len(data).to_bytes(4, "big") + data)
    await writer.drain()


@dataclass
class ReceivedFile:
    filename: str
    saved_path: Path
    size: int
    sender_fingerprint: str | None
    signature_valid: bool | None


def _pack(filename: str, content: bytes) -> bytes:
    name = filename.encode()
    return len(name).to_bytes(2, "big") + name + content


def _unpack(payload: bytes) -> tuple[str, bytes]:
    n = int.from_bytes(payload[:2], "big")
    name = payload[2 : 2 + n].decode()
    return name, payload[2 + n :]


def _safe_name(name: str) -> str:
    """Strip any directory components to prevent path traversal."""
    base = os.path.basename(name.replace("\\", "/"))
    return base or "received.bin"


def _unique_path(path: Path) -> Path:
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    i = 1
    while True:
        candidate = path.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists():
            return candidate
        i += 1


async def send_file(
    host: str,
    port: int,
    identity: keys.KeyPair,
    peer_public: Point,
    path: Path,
) -> dict:
    """Encrypt ``path`` to ``peer_public`` and send it to ``host:port``.

    Returns the peer's acknowledgement, e.g. ``{"ok": True, "saved": "file"}``.
    """
    path = Path(path)
    payload = _pack(path.name, path.read_bytes())
    blob = envelope.encrypt(peer_public.curve, payload, [peer_public], signer=identity)

    reader, writer = await asyncio.open_connection(host, port)
    try:
        await write_frame(writer, blob)
        return json.loads(await read_frame(reader))
    finally:
        writer.close()
        try:
            await writer.wait_closed()
        except OSError:
            pass


async def _ack(writer: asyncio.StreamWriter, obj: dict) -> None:
    try:
        await write_frame(writer, json.dumps(obj).encode())
    except OSError:
        pass


async def handle_incoming(
    reader: asyncio.StreamReader,
    writer: asyncio.StreamWriter,
    identity: keys.KeyPair,
    received_dir: Path,
) -> ReceivedFile | None:
    """Receive one file on an accepted connection; save it and return info."""
    try:
        blob = await read_frame(reader)
    except (asyncio.IncompleteReadError, OSError):
        return None

    try:
        payload = envelope.decrypt(blob, identity)
    except envelope.NotARecipientError:
        await _ack(writer, {"ok": False, "error": "not addressed to this identity"})
        return None
    except envelope.VaultError as exc:
        await _ack(writer, {"ok": False, "error": str(exc)})
        return None

    valid, signer_pub = envelope.verify_signature(blob)
    filename, content = _unpack(payload)
    received_dir = Path(received_dir)
    received_dir.mkdir(parents=True, exist_ok=True)
    dest = _unique_path(received_dir / _safe_name(filename))
    dest.write_bytes(content)
    await _ack(writer, {"ok": True, "saved": dest.name})

    return ReceivedFile(
        filename=filename,
        saved_path=dest,
        size=len(content),
        sender_fingerprint=keys.fingerprint(signer_pub) if signer_pub else None,
        signature_valid=valid if signer_pub else None,
    )


async def serve(
    host: str,
    port: int,
    identity: keys.KeyPair,
    received_dir: Path,
    on_received,
) -> asyncio.base_events.Server:
    """Start a receiver server. ``on_received`` is called per saved file."""

    async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received = await handle_incoming(reader, writer, identity, received_dir)
        finally:
            writer.close()
        if received is not None:
            on_received(received)

    return await asyncio.start_server(_client, host, port)
