import asyncio
import socket

import discovery as disco
import drop
import keys
from curves import P256
from drop_tui import DropApp
from identity import Identity


def _free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class _FakeDiscovery:
    def __init__(self, peers):
        self._peers = peers

    def start(self):
        pass

    def stop(self):
        pass

    def peers(self):
        return list(self._peers)


def _peer(name, kp, port):
    return disco.Peer(
        name=name,
        address="127.0.0.1",
        port=port,
        curve="P-256",
        public_hex=keys.public_key_to_bytes(kp.public, compressed=True).hex(),
    )


def test_drop_tui_receives_file(tmp_path):
    bob = Identity("bob", keys.generate_keypair(P256))
    alice = keys.generate_keypair(P256)

    port = _free_port()
    recv_dir = tmp_path / "recv"
    src = tmp_path / "hello.txt"
    src.write_bytes(b"hi bob")
    app = DropApp(
        bob, host="127.0.0.1", port=port,
        received_dir=recv_dir, discovery=_FakeDiscovery([]),
    )

    async def go():
        async with app.run_test() as pilot:
            ack = None
            for _ in range(300):
                try:
                    ack = await drop.send_file("127.0.0.1", port, alice, bob.keypair.public, src)
                    break
                except (ConnectionRefusedError, OSError):
                    await pilot.pause()
                    await asyncio.sleep(0.02)
            assert ack is not None and ack["ok"] is True

            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if app._received:
                    break
            assert app._received
            assert app._received[0].filename == "hello.txt"
            assert (recv_dir / "hello.txt").read_bytes() == b"hi bob"

    asyncio.run(asyncio.wait_for(go(), timeout=20))


def test_selecting_a_file_in_the_modal_does_not_reopen_it(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_bytes(b"a")
    (tmp_path / "b.txt").write_bytes(b"b")

    alice = Identity("alice", keys.generate_keypair(P256))
    bob = keys.generate_keypair(P256)
    app = DropApp(
        alice, host="127.0.0.1", port=_free_port(),
        received_dir=tmp_path / "recv", discovery=_FakeDiscovery([_peer("bob", bob, _free_port())]),
    )

    async def go():
        async with app.run_test() as pilot:
            app._refresh_peers()
            await pilot.pause()
            app.query_one("#peers").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.screen_stack) == 2

            app.screen.query_one("#files").focus()
            await pilot.pause()
            await pilot.press("enter")
            await pilot.pause()
            assert len(app.screen_stack) == 2

    asyncio.run(asyncio.wait_for(go(), timeout=20))


def test_drop_tui_sends_file(tmp_path):
    alice = Identity("alice", keys.generate_keypair(P256))
    carol = keys.generate_keypair(P256)

    carol_port = _free_port()
    self_port = _free_port()
    carol_recv = tmp_path / "carol"
    src = tmp_path / "doc.txt"
    src.write_bytes(b"from alice")

    app = DropApp(
        alice, host="127.0.0.1", port=self_port,
        received_dir=tmp_path / "a", discovery=_FakeDiscovery([_peer("carol", carol, carol_port)]),
    )

    async def go():
        got = []
        server = await drop.serve("127.0.0.1", carol_port, carol, carol_recv, got.append)
        async with app.run_test() as pilot:
            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if app._peers:
                    break
            assert app._peers, "peer never appeared in the radar"

            app.send_to(app._peers[0], str(src))
            for _ in range(300):
                await pilot.pause()
                await asyncio.sleep(0.01)
                if got:
                    break
            assert got
            assert got[0].filename == "doc.txt"
            assert got[0].saved_path.read_bytes() == b"from alice"

        server.close()
        await server.wait_closed()

    asyncio.run(asyncio.wait_for(go(), timeout=20))
