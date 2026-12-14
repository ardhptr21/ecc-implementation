import asyncio
import json

import drop
import envelope
import keys
from curves import P256

def test_send_and_receive_file(tmp_path):
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"
    src = tmp_path / "report.txt"
    src.write_bytes(b"quarterly numbers: up and to the right")

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        ack = await drop.send_file("127.0.0.1", port, alice, bob.public, src)
        assert ack["ok"] is True
        assert ack["saved"] == "report.txt"

        for _ in range(100):
            if got:
                break
            await asyncio.sleep(0.01)
        assert got, "receiver never reported the file"
        rf = got[0]
        assert rf.filename == "report.txt"
        assert rf.saved_path.read_bytes() == src.read_bytes()
        assert rf.signature_valid is True
        assert rf.sender_fingerprint == keys.fingerprint(alice.public)

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_wrong_recipient_is_rejected(tmp_path):
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    carol = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"
    src = tmp_path / "secret.txt"
    src.write_bytes(b"for carol only")

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        ack = await drop.send_file("127.0.0.1", port, alice, carol.public, src)
        assert ack["ok"] is False
        await asyncio.sleep(0.05)
        assert got == []
        assert not received_dir.exists() or list(received_dir.iterdir()) == []

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_unsigned_file_is_rejected(tmp_path):
    bob = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        blob = envelope.encrypt(bob.public.curve, drop._pack("x.txt", b"data"), [bob.public])
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await drop.write_frame(writer, blob)
        ack = json.loads(await drop.read_frame(reader))
        writer.close()

        assert ack["ok"] is False
        await asyncio.sleep(0.05)
        assert got == []
        assert not received_dir.exists() or list(received_dir.iterdir()) == []

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_tampered_signature_is_rejected(tmp_path):
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        blob = envelope.encrypt(
            bob.public.curve, drop._pack("x.txt", b"data"), [bob.public], signer=alice
        )
        header, body = envelope._parse(blob)
        header["signature"]["r"] = (header["signature"]["r"] + 1) % P256.n
        forged = envelope._serialize(header, body)

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await drop.write_frame(writer, forged)
        ack = json.loads(await drop.read_frame(reader))
        writer.close()

        assert ack["ok"] is False
        await asyncio.sleep(0.05)
        assert got == []
        assert not received_dir.exists() or list(received_dir.iterdir()) == []

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_malformed_envelope_is_rejected(tmp_path):
    bob = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        blob = envelope.MAGIC + len(b"{}").to_bytes(4, "big") + b"{}"
        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        await drop.write_frame(writer, blob)
        ack = json.loads(await drop.read_frame(reader))
        writer.close()

        assert ack["ok"] is False
        await asyncio.sleep(0.05)
        assert got == []
        assert not received_dir.exists() or list(received_dir.iterdir()) == []

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_oversize_frame_is_dropped(tmp_path):
    bob = keys.generate_keypair(P256)

    async def scenario():
        server = await drop.serve("127.0.0.1", 0, bob, tmp_path / "recv", lambda rf: None)
        port = server.sockets[0].getsockname()[1]

        reader, writer = await asyncio.open_connection("127.0.0.1", port)
        writer.write((drop.MAX_FRAME_SIZE + 1).to_bytes(4, "big"))
        await writer.drain()
        assert await reader.read() == b""
        writer.close()

        probe_reader, probe_writer = await asyncio.open_connection("127.0.0.1", port)
        probe_writer.close()

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))

def test_filename_collision_is_renamed(tmp_path):
    alice = keys.generate_keypair(P256)
    bob = keys.generate_keypair(P256)
    received_dir = tmp_path / "recv"
    src = tmp_path / "note.txt"
    src.write_bytes(b"v1")

    async def scenario():
        got = []
        server = await drop.serve("127.0.0.1", 0, bob, received_dir, got.append)
        port = server.sockets[0].getsockname()[1]

        await drop.send_file("127.0.0.1", port, alice, bob.public, src)
        src.write_bytes(b"v2")
        await drop.send_file("127.0.0.1", port, alice, bob.public, src)

        for _ in range(100):
            if len(got) >= 2:
                break
            await asyncio.sleep(0.01)
        names = sorted(p.saved_path.name for p in got)
        assert names == ["note (1).txt", "note.txt"]

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))
