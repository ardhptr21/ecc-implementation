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
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    return await reader.readexactly(length)

async def write_frame(writer: asyncio.StreamWriter, data: bytes) -> None:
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
    *,
    log=None,
) -> dict:
    emit = log or (lambda *_: None)
    path = Path(path)
    data = path.read_bytes()
    emit(f"packing {path.name} ({len(data)} bytes), then encrypting to the peer")
    payload = _pack(path.name, data)
    blob = envelope.encrypt(
        peer_public.curve, payload, [peer_public], signer=identity, log=log
    )

    emit(f"opening TCP connection to {host}:{port}")
    reader, writer = await asyncio.open_connection(host, port)
    try:
        await write_frame(writer, blob)
        emit(f"sent {len(blob)} bytes of ciphertext; awaiting ack")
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
    *,
    log=None,
) -> ReceivedFile | None:
    emit = log or (lambda *_: None)
    try:
        blob = await read_frame(reader)
    except (asyncio.IncompleteReadError, OSError):
        return None
    emit(f"incoming envelope: {len(blob)} bytes of ciphertext")

    try:
        payload = envelope.decrypt(blob, identity, log=log)
    except envelope.NotARecipientError:
        emit("rejected: envelope is not addressed to this identity")
        await _ack(writer, {"ok": False, "error": "not addressed to this identity"})
        return None
    except envelope.VaultError as exc:
        emit(f"rejected: {exc}")
        await _ack(writer, {"ok": False, "error": str(exc)})
        return None

    valid, signer_pub = envelope.verify_signature(blob)
    if signer_pub is not None:
        emit(f"ECDSA signature check: {'VALID' if valid else 'INVALID'}")
    else:
        emit("envelope is unsigned")
    filename, content = _unpack(payload)
    received_dir = Path(received_dir)
    received_dir.mkdir(parents=True, exist_ok=True)
    dest = _unique_path(received_dir / _safe_name(filename))
    dest.write_bytes(content)
    emit(f"saved as {dest.name}")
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
    *,
    log=None,
) -> asyncio.base_events.Server:

    async def _client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            received = await handle_incoming(reader, writer, identity, received_dir, log=log)
        finally:
            writer.close()
        if received is not None:
            on_received(received)

    return await asyncio.start_server(_client, host, port)
