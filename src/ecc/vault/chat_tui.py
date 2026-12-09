"""Textual UI for the encrypted chat, with optional LAN auto-discovery.

Three ways in:
  * discover mode (default): a lobby lists peers found on the network; pick one
    to connect, or get connected to by someone who picks you.
  * listen mode: wait for a direct incoming connection.
  * connect mode: dial a specific host.

In every mode the result is a `ChatSession` established on the app's single
event loop; the chat screen then shows a live signature check per message and a
crypto inspector with both fingerprints.
"""

from __future__ import annotations

import asyncio

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import Screen
from textual.widgets import DataTable, Footer, Header, Input, RichLog, Static

from .. import keys
from . import chat
from . import discovery as disco
from . import keyring as kr


class LobbyScreen(Screen):
    """Lists peers discovered on the LAN; select one to connect."""

    BINDINGS = [
        ("r", "refresh", "Refresh"),
        ("escape", "app.quit", "Quit"),
    ]

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        yield Static(id="me")
        yield DataTable(id="peers", cursor_type="row")
        yield Static("[dim]Enter: connect to selected peer   r: refresh   Esc: quit[/dim]")
        yield Footer()

    def on_mount(self) -> None:
        app: "ChatApp" = self.app  # type: ignore[assignment]
        me = (
            f"[b]you[/b]: {app.identity_name}  "
            f"{keys.fingerprint(app.identity.public)[:20]}…\n"
            f"listening on port {app.port} — others can connect to you too"
        )
        self.query_one("#me", Static).update(me)
        table = self.query_one("#peers", DataTable)
        table.add_columns("name", "address", "port", "status")
        table.focus()
        self.refresh_peers()
        self.set_interval(1.5, self.refresh_peers)

    def refresh_peers(self) -> None:
        app: "ChatApp" = self.app  # type: ignore[assignment]
        table = self.query_one("#peers", DataTable)
        table.clear()
        self._peers = app.discovered_peers()
        for peer in self._peers:
            known = app.ring.name_for_fingerprint(peer.fingerprint)
            status = f"verified: {known}" if known else "new"
            table.add_row(peer.name, peer.address, str(peer.port), status)

    def action_refresh(self) -> None:
        self.refresh_peers()

    def on_data_table_row_selected(self, event: DataTable.RowSelected) -> None:
        row = event.cursor_row
        if row is None or row >= len(self._peers):
            return
        self.app.dial(self._peers[row])  # type: ignore[attr-defined]


class ChatApp(App[None]):
    CSS = """
    #panes { height: 1fr; }
    #conversation { width: 2fr; border: round $primary; padding: 0 1; }
    #inspector { width: 1fr; border: round $secondary; padding: 0 1; }
    #messages { height: 1fr; }
    #peers { height: 1fr; }
    Input { dock: bottom; }
    """

    BINDINGS = [("ctrl+c", "quit", "Quit")]

    def __init__(
        self,
        ring: kr.Keyring,
        identity: keys.KeyPair,
        identity_name: str,
        *,
        discover: bool = False,
        listen: bool = False,
        host: str = "0.0.0.0",
        port: int = 9999,
        discovery: disco.Discovery | None = None,
    ) -> None:
        super().__init__()
        self.ring = ring
        self.identity = identity
        self.identity_name = identity_name
        self.discover = discover
        self.listen = listen
        self.host = host
        self.port = port
        self.session: chat.ChatSession | None = None
        self._server = None
        self._discovery = discovery
        self._received: list[str] = []  # observable by tests

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="panes"):
            with Vertical(id="conversation"):
                yield RichLog(id="messages", markup=True, wrap=True)
            with Vertical(id="inspector"):
                yield Static("connecting…", id="inspect")
        yield Input(placeholder="message  (/forge <msg> sends a bad signature)", id="input")
        yield Footer()

    def on_mount(self) -> None:
        self.title = "ecc-vault chat"
        self.sub_title = f"as {self.identity_name}"
        self._messages = self.query_one("#messages", RichLog)
        self._inspect = self.query_one("#inspect", Static)
        self._log(f"[dim]you are {self.identity_name} ({keys.fingerprint(self.identity.public)[:16]}…)[/dim]")

        if self.discover:
            if self._discovery is None:
                self._discovery = disco.Discovery(self.identity_name, self.identity, self.port)
            self.run_worker(self._start_discovery, thread=True, name="disco-start")
            self.run_worker(self._accept_worker(), name="accept")
            self.push_screen(LobbyScreen())
        elif self.listen:
            self.run_worker(self._accept_worker(), name="accept")
        else:
            self.run_worker(self._connect_worker(self.host, self.port), name="connect")

    # --- helpers ---------------------------------------------------------

    def _log(self, text: str) -> None:
        self._messages.write(text)

    def discovered_peers(self):
        return self._discovery.peers() if self._discovery else []

    def _peer_label(self) -> str:
        if self.session is None:
            return "peer"
        name = self.ring.name_for_fingerprint(self.session.peer_fingerprint)
        return name or "peer (unverified)"

    def _start_discovery(self) -> None:
        try:
            self._discovery.start()
        except Exception as exc:  # noqa: BLE001
            self.call_from_thread(self._log, f"[yellow]discovery unavailable: {exc}[/yellow]")

    def _update_inspector(self) -> None:
        if self.session is None:
            return
        s = self.session
        peer_name = self.ring.name_for_fingerprint(s.peer_fingerprint)
        peer_line = peer_name or "[yellow]unverified[/yellow]"
        text = "\n".join(
            [
                f"curve:  {self.identity.curve.name}",
                "cipher: AES-256-GCM",
                "kex:    static ECDH + HKDF",
                "",
                f"[b]you[/b]: {self.identity_name}",
                f"  {s.my_fingerprint[:32]}",
                f"  {s.my_fingerprint[32:]}",
                "",
                f"[b]peer[/b]: {peer_line}",
                f"  {s.peer_fingerprint[:32]}",
                f"  {s.peer_fingerprint[32:]}",
                "",
                "[b]session key[/b]",
                f"  {s.session_key_fingerprint[:32]}",
                f"  {s.session_key_fingerprint[32:]}",
                "",
                "[dim]Confirm fingerprints match on",
                "both screens to rule out MITM.[/dim]",
            ]
        )
        self._inspect.update(text)

    # --- connection establishment ---------------------------------------

    async def _accept_worker(self) -> None:
        try:
            session, self._server = await chat.accept_one(self.host, self.port, self.identity)
        except (asyncio.CancelledError, OSError):
            return
        self._session_ready(session)

    async def _connect_worker(self, host: str, port: int) -> None:
        self._log(f"[dim]connecting to {host}:{port}…[/dim]")
        try:
            session = await chat.connect(host, port, self.identity)
        except Exception as exc:  # noqa: BLE001
            self._log(f"[red]connection failed: {exc}[/red]")
            return
        self._session_ready(session)

    def dial(self, peer: disco.Peer) -> None:
        self._log(f"[dim]connecting to {peer.name} at {peer.address}:{peer.port}…[/dim]")
        self.run_worker(self._dial_worker(peer), name="dial")

    async def _dial_worker(self, peer: disco.Peer) -> None:
        try:
            session = await chat.connect(peer.address, peer.port, self.identity)
        except Exception as exc:  # noqa: BLE001
            self._log(f"[red]could not connect to {peer.name}: {exc}[/red]")
            return
        self._session_ready(session, expected=peer.public_key())

    def _session_ready(self, session: chat.ChatSession, expected=None) -> None:
        if self.session is not None:
            self.run_worker(session.close(), name="drop-dup")
            return
        self.session = session
        if expected is not None and session.peer_public != expected:
            self._log("[red]WARNING: peer's key differs from its advertised key![/red]")
        self._teardown_discovery()
        if isinstance(self.screen, LobbyScreen):
            self.pop_screen()
        self._update_inspector()
        self._log("[green]secure channel established.[/green] messages are end-to-end encrypted.")
        self.run_worker(self._read_loop(), name="read")

    def _teardown_discovery(self) -> None:
        if self._discovery is not None:
            discovery = self._discovery
            self._discovery = None
            self.run_worker(discovery.stop, thread=True, name="disco-stop")
        if self._server is not None:
            self._server.close()
            self._server = None

    async def _read_loop(self) -> None:
        assert self.session is not None
        while True:
            try:
                msg = await self.session.recv_message()
            except (asyncio.IncompleteReadError, ConnectionError, OSError):
                self._log("[yellow]peer disconnected.[/yellow]")
                return
            self._received.append(msg.text)
            mark = "[green]✓[/green]" if msg.signature_valid else "[red]✗ FORGED[/red]"
            self._log(f"{mark} [b]{self._peer_label()}[/b]: {msg.text}")

    async def _send(self, text: str, forge: bool) -> None:
        if self.session is None:
            self._log("[yellow]not connected yet[/yellow]")
            return
        try:
            await self.session.send_text(text, forge=forge)
        except Exception as exc:  # noqa: BLE001
            self._log(f"[red]send failed: {exc}[/red]")
            return
        tag = " [red](forged signature)[/red]" if forge else ""
        self._log(f"[cyan]you[/cyan]: {text}{tag}")

    # --- input -----------------------------------------------------------

    def on_input_submitted(self, event: Input.Submitted) -> None:
        text = event.value.strip()
        event.input.value = ""
        if not text:
            return
        forge = False
        if text.startswith("/forge "):
            forge = True
            text = text[len("/forge ") :]
        if not text:
            return
        self.run_worker(self._send(text, forge), name="send")

    async def on_unmount(self) -> None:
        if self.session is not None:
            await self.session.close()
        self._teardown_discovery()


def run(
    ring: kr.Keyring,
    identity: keys.KeyPair,
    identity_name: str,
    *,
    discover: bool = False,
    listen: bool = False,
    host: str = "0.0.0.0",
    port: int = 9999,
) -> None:
    ChatApp(
        ring,
        identity,
        identity_name,
        discover=discover,
        listen=listen,
        host=host,
        port=port,
    ).run()
