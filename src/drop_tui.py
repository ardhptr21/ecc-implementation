from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import Button, DataTable, Footer, Header, Input, Label, RichLog, Static

import discovery as disco
import drop


class SendFileModal(ModalScreen):
    def __init__(self, peer_name):
        super().__init__()
        self._peer_name = peer_name
        self._files = []

    def compose(self):
        with Vertical(id="dialog"):
            yield Label(f"Send a file to {self._peer_name}", classes="title")
            yield Input(placeholder="path to a file", id="path")
            yield Label("…or pick from the current folder:")
            yield DataTable(id="files", cursor_type="row")
            with Horizontal(classes="buttons"):
                yield Button("Send", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_mount(self):
        table = self.query_one("#files", DataTable)
        cwd = Path.cwd()
        table.add_columns(f"files in {cwd}")
        for path in sorted(cwd.iterdir()):
            if path.is_file():
                table.add_row(path.name)
                self._files.append(path)
        self.query_one("#path", Input).focus()

    def on_data_table_row_selected(self, event):
        if event.cursor_row is not None and event.cursor_row < len(self._files):
            self.query_one("#path", Input).value = str(self._files[event.cursor_row])

    def on_input_submitted(self, event):
        if event.value.strip():
            self.dismiss(event.value.strip())

    def on_button_pressed(self, event):
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        value = self.query_one("#path", Input).value.strip()
        if not value:
            self.notify("choose a file first", severity="error")
            return
        self.dismiss(value)


class DropApp(App):
    CSS = """
    #panes { height: 1fr; }
    #peers_pane { width: 1fr; border: round $primary; padding: 0 1; }
    #log_pane { width: 1fr; border: round $secondary; padding: 0 1; }
    #peers, #log { height: 1fr; }
    #dialog { background: $panel; border: thick $primary; padding: 1 2; width: 76; height: auto; }
    .title { text-style: bold; color: $accent; }
    .buttons { height: auto; align: right middle; padding-top: 1; }
    .buttons Button { margin-left: 1; }
    #files { height: 10; }
    """

    BINDINGS = [
        ("r", "refresh", "Refresh"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, me, host="0.0.0.0", port=9999, received_dir=None, discovery=None):
        super().__init__()
        self.me = me
        self.host = host
        self.port = port
        self.received_dir = Path(received_dir) if received_dir else Path.cwd() / "received"
        self._discovery = discovery
        self._server = None
        self._peers = []
        self._received = []

    def compose(self):
        yield Header(show_clock=True)
        with Horizontal(id="panes"):
            with Vertical(id="peers_pane"):
                yield Label("[b]Peers on the network[/b]")
                yield DataTable(id="peers", cursor_type="row")
            with Vertical(id="log_pane"):
                yield Label("[b]Transfers[/b]")
                yield RichLog(id="log", markup=True, wrap=True)
        yield Static("Enter: send a file to the selected peer   r: refresh   q: quit", id="hint")
        yield Footer()

    def on_mount(self):
        self.title = "ecc-vault drop"
        self.sub_title = f"as {self.me.name}"
        self._log_widget = self.query_one("#log", RichLog)
        self.query_one("#peers", DataTable).add_columns("name", "address", "fingerprint")
        self._log(f"[dim]you are {self.me.name} ({self.me.fingerprint[:16]}…)[/dim]")
        self._log(f"[dim]received files are saved to {self.received_dir}[/dim]")

        if self._discovery is None:
            self._discovery = disco.Discovery(self.me.name, self.me.keypair, self.port)
        self.run_worker(self._start_discovery, thread=True, name="disco-start")
        self.run_worker(self._start_server(), name="server")
        self.set_interval(1.5, self._refresh_peers)
        self._refresh_peers()

    def _log(self, text):
        self._log_widget.write(text)

    def _step(self, text):
        self._log_widget.write(f"[dim]    {text}[/dim]")

    def discovered_peers(self):
        return self._discovery.peers() if self._discovery else []

    def _start_discovery(self):
        try:
            self._discovery.start()
        except Exception as exc:
            self.call_from_thread(self._log, f"[yellow]discovery unavailable: {exc}[/yellow]")

    async def _start_server(self):
        try:
            self._server = await drop.serve(
                self.host, self.port, self.me.keypair, self.received_dir,
                self._on_received, log=self._step,
            )
        except OSError as exc:
            self._log(f"[red]cannot receive (port {self.port}): {exc}[/red]")

    def _refresh_peers(self):
        table = self.query_one("#peers", DataTable)
        table.clear()
        self._peers = self.discovered_peers()
        for peer in self._peers:
            table.add_row(peer.name, peer.address, peer.fingerprint[:16] + "…")

    def action_refresh(self):
        self._refresh_peers()

    def _on_received(self, rf):
        self._received.append(rf)
        if rf.sender_fingerprint:
            sig = "[green]✓[/green]" if rf.signature_valid else "[red]✗[/red]"
            sender = f"{rf.sender_fingerprint[:16]}… {sig}"
        else:
            sender = "unsigned"
        self._log(f"[green]received[/green] {rf.filename} ({rf.size} B) from {sender} -> {rf.saved_path}")

    def on_data_table_row_selected(self, event):
        if event.data_table.id != "peers":
            return
        row = event.cursor_row
        if row is None or row >= len(self._peers):
            return
        peer = self._peers[row]

        def cb(path):
            if path:
                self.send_to(peer, path)

        self.push_screen(SendFileModal(peer.name), cb)

    def send_to(self, peer, path):
        self.run_worker(self._send_worker(peer, path), name="send")

    async def _send_worker(self, peer, path):
        file = Path(path)
        if not file.is_file():
            self._log(f"[red]no such file: {file}[/red]")
            return
        self._log(f"[dim]sending {file.name} to {peer.name}…[/dim]")
        try:
            ack = await drop.send_file(
                peer.address, peer.port, self.me.keypair, peer.public_key(), file,
                log=self._step,
            )
        except Exception as exc:
            self._log(f"[red]send to {peer.name} failed: {exc}[/red]")
            return
        if ack.get("ok"):
            self._log(f"[green]sent[/green] {file.name} to {peer.name} (saved as {ack.get('saved')})")
        else:
            self._log(f"[red]{peer.name} rejected the file: {ack.get('error')}[/red]")

    async def on_unmount(self):
        if self._discovery is not None:
            discovery = self._discovery
            self._discovery = None
            self.run_worker(discovery.stop, thread=True, name="disco-stop")
        if self._server is not None:
            self._server.close()


def run(me, host="0.0.0.0", port=9999, received_dir=None):
    DropApp(me, host=host, port=port, received_dir=received_dir).run()
