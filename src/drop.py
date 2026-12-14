import asyncio
import json
import os
from dataclasses import dataclass
from pathlib import Path

import envelope
import keys


MAX_FRAME_SIZE = 1 << 30


async def read_frame(reader):
    header = await reader.readexactly(4)
    length = int.from_bytes(header, "big")
    if length > MAX_FRAME_SIZE:
        raise ValueError(f"frame too large: {length} bytes")
    return await reader.readexactly(length)


async def write_frame(writer, data):
    writer.write(len(data).to_bytes(4, "big") + data)
    await writer.drain()


@dataclass
class ReceivedFile:
    filename: str
    saved_path: Path
    size: int
    sender_fingerprint: str | None
    signature_valid: bool | None


def _pack(filename, content):
    name = filename.encode()
    return len(name).to_bytes(2, "big") + name + content


def _unpack(payload):
    n = int.from_bytes(payload[:2], "big")
    name = payload[2 : 2 + n].decode("utf-8", "replace")
    return name, payload[2 + n :]


def _safe_name(name):
    base = os.path.basename(name.replace("\\", "/"))
    return base or "received.bin"


def _unique_path(path):
    if not path.exists():
        return path
    stem, suffix = path.stem, path.suffix
    i = 1
    while True:
        candidate = path.with_name(f"{stem} ({i}){suffix}")
        if not candidate.exists():
            return candidate
        i += 1


async def send_file(host, port, identity, peer_public, path, log=None):
    emit = log or (lambda *_: None)
    path = Path(path)
    data = path.read_bytes()
    emit(f"packing {path.name} ({len(data)} bytes), then encrypting to the peer")
    payload = _pack(path.name, data)
    blob = envelope.encrypt(peer_public.curve, payload, [peer_public], signer=identity, log=log)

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


async def _ack(writer, obj):
    try:
        await write_frame(writer, json.dumps(obj).encode())
    except OSError:
        pass


async def handle_incoming(reader, writer, identity, received_dir, log=None):
    emit = log or (lambda *_: None)
    try:
        blob = await read_frame(reader)
    except (asyncio.IncompleteReadError, OSError, ValueError):
        return None
    emit(f"incoming envelope: {len(blob)} bytes of ciphertext")

    try:
        payload = envelope.decrypt(blob, identity, log=log)
        valid, signer_pub = envelope.verify_signature(blob)
    except envelope.NotARecipientError:
        emit("rejected: envelope is not addressed to this identity")
        await _ack(writer, {"ok": False, "error": "not addressed to this identity"})
        return None
    except envelope.VaultError as exc:
        emit(f"rejected: {exc}")
        await _ack(writer, {"ok": False, "error": str(exc)})
        return None

    if signer_pub is None:
        emit("rejected: the file is not signed")
        await _ack(writer, {"ok": False, "error": "file is not signed"})
        return None
    if not valid:
        emit("rejected: ECDSA signature is INVALID")
        await _ack(writer, {"ok": False, "error": "signature verification failed"})
        return None
    emit("ECDSA signature check: VALID")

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
        sender_fingerprint=keys.fingerprint(signer_pub),
        signature_valid=True,
    )


async def serve(host, port, identity, received_dir, on_received, log=None):
    async def _client(reader, writer):
        try:
            received = await handle_incoming(reader, writer, identity, received_dir, log=log)
        finally:
            writer.close()
        if received is not None:
            on_received(received)

    return await asyncio.start_server(_client, host, port)
