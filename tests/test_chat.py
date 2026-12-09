"""Tests for the encrypted chat protocol over loopback TCP."""

from __future__ import annotations

import asyncio

from ecc import P256, keys
from ecc.vault import chat


def _pair():
    return keys.generate_keypair(P256), keys.generate_keypair(P256)


def test_handshake_and_bidirectional_messages():
    alice, bob = _pair()

    async def scenario():
        server_sessions = []

        async def handle(reader, writer):
            server_sessions.append(await chat.handshake(reader, writer, bob))

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        client = await chat.connect("127.0.0.1", port, alice)
        for _ in range(50):
            if server_sessions:
                break
            await asyncio.sleep(0.01)
        server_session = server_sessions[0]

        # both sides derive the same session key
        assert client.session_key == server_session.session_key
        # each side sees the other's fingerprint
        assert client.peer_fingerprint == keys.fingerprint(bob.public)
        assert server_session.peer_fingerprint == keys.fingerprint(alice.public)

        # alice -> bob
        await client.send_text("hello bob")
        msg = await server_session.recv_message()
        assert msg.text == "hello bob"
        assert msg.signature_valid is True
        assert msg.sender_fingerprint == keys.fingerprint(alice.public)

        # bob -> alice
        await server_session.send_text("hi alice")
        msg2 = await client.recv_message()
        assert msg2.text == "hi alice" and msg2.signature_valid

        await client.close()
        await server_session.close()
        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))


def test_forged_signature_detected():
    alice, bob = _pair()

    async def scenario():
        server_sessions = []

        async def handle(reader, writer):
            server_sessions.append(await chat.handshake(reader, writer, bob))

        server = await asyncio.start_server(handle, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]
        client = await chat.connect("127.0.0.1", port, alice)
        for _ in range(50):
            if server_sessions:
                break
            await asyncio.sleep(0.01)
        server_session = server_sessions[0]

        # a forged message still decrypts (correct session key) but fails ECDSA
        await client.send_text("trust me", forge=True)
        msg = await server_session.recv_message()
        assert msg.text == "trust me"
        assert msg.signature_valid is False

        await client.close()
        await server_session.close()
        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))


def test_accept_one_helper():
    alice, bob = _pair()

    async def scenario():
        # Start the listener, grab its port, then connect.
        loop = asyncio.get_running_loop()
        incoming = loop.create_future()

        async def on_client(reader, writer):
            if not incoming.done():
                incoming.set_result((reader, writer))

        server = await asyncio.start_server(on_client, "127.0.0.1", 0)
        port = server.sockets[0].getsockname()[1]

        client_task = asyncio.create_task(chat.connect("127.0.0.1", port, alice))
        reader, writer = await incoming
        server_session = await chat.handshake(reader, writer, bob)
        client = await client_task

        assert client.session_key == server_session.session_key
        await client.close()
        await server_session.close()
        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(scenario(), timeout=10))
