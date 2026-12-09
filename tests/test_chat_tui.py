"""End-to-end test of the chat TUI: a real client connects over loopback."""

from __future__ import annotations

import asyncio
import socket

from textual.widgets import DataTable

from ecc import P256, keys
from ecc.vault import chat
from ecc.vault import discovery as disco
from ecc.vault import keyring as kr
from ecc.vault.chat_tui import ChatApp, LobbyScreen


def _free_port() -> int:
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _FakeDiscovery:
    def __init__(self, peers):
        self._peers = peers
        self.started = False
        self.stopped = False

    def start(self):
        self.started = True

    def stop(self):
        self.stopped = True

    def peers(self):
        return list(self._peers)


def test_chat_tui_establishes_and_receives(tmp_path):
    ring = kr.Keyring(home=tmp_path / "kr")
    ring.create_identity("host", P256)
    host_kp = ring.load_identity("host")
    # register the peer as a known contact so the inspector shows it verified
    peer_kp = keys.generate_keypair(P256)
    ring.import_contact("peer", kr.encode_public(peer_kp.public))

    port = _free_port()
    app = ChatApp(ring, host_kp, "host", listen=True, host="127.0.0.1", port=port)

    async def go():
        async with app.run_test() as pilot:
            # connect a client once the app is listening
            client = None
            for _ in range(200):
                try:
                    client = await chat.connect("127.0.0.1", port, peer_kp)
                    break
                except (ConnectionRefusedError, OSError):
                    await asyncio.sleep(0.02)
            assert client is not None, "app never started listening"

            for _ in range(200):
                if app.session is not None:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert app.session is not None
            assert app.session.session_key == client.session_key

            await client.send_text("ping from peer")
            for _ in range(200):
                if app._received:
                    break
                await pilot.pause()
                await asyncio.sleep(0.01)
            assert "ping from peer" in app._received

            await client.close()

    asyncio.run(asyncio.wait_for(go(), timeout=20))


def test_chat_tui_discovery_lobby_connects(tmp_path):
    ring = kr.Keyring(home=tmp_path / "kr")
    ring.create_identity("alice", P256)
    alice_kp = ring.load_identity("alice")
    bob_kp = keys.generate_keypair(P256)

    bob_port = _free_port()
    self_port = _free_port()
    fake_peer = disco.Peer(
        name="bob",
        address="127.0.0.1",
        port=bob_port,
        curve="P-256",
        public_hex=keys.public_key_to_bytes(bob_kp.public, compressed=True).hex(),
    )
    app = ChatApp(
        ring,
        alice_kp,
        "alice",
        discover=True,
        host="127.0.0.1",
        port=self_port,
        discovery=_FakeDiscovery([fake_peer]),
    )

    async def go():
        bob_sessions = []

        async def handle(reader, writer):
            bob_sessions.append(await chat.handshake(reader, writer, bob_kp))

        server = await asyncio.start_server(handle, "127.0.0.1", bob_port)

        async with app.run_test() as pilot:
            # lobby appears and lists the discovered peer
            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if isinstance(app.screen, LobbyScreen):
                    tbl = app.screen.query_one("#peers", DataTable)
                    if tbl.row_count >= 1:
                        break
            assert isinstance(app.screen, LobbyScreen)
            assert app.screen.query_one("#peers", DataTable).row_count == 1

            # select the peer -> connect
            await pilot.press("enter")
            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if app.session is not None:
                    break
            assert app.session is not None

            for _ in range(300):
                if bob_sessions:
                    break
                await asyncio.sleep(0.01)
            assert app.session.session_key == bob_sessions[0].session_key

            # bob -> alice, received in the app
            await bob_sessions[0].send_text("hi alice")
            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if app._received:
                    break
            assert "hi alice" in app._received

            await bob_sessions[0].close()

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(go(), timeout=25))
