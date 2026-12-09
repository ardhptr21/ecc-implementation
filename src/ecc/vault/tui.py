"""Textual TUI for ecc-vault.

Two panes: the keyring (identities + contacts) on the left, the current
directory's files on the right. A crypto-inspector log along the bottom shows
the result of each action and the internals of any ``.ecc`` envelope.

Keybindings: g generate identity, i import contact, x export public key,
e encrypt, d decrypt, enter inspect, r refresh, q quit.
"""

from __future__ import annotations

from pathlib import Path

from textual.app import App, ComposeResult
from textual.containers import Horizontal, Vertical
from textual.screen import ModalScreen
from textual.widgets import (
    Button,
    DataTable,
    Footer,
    Header,
    Input,
    Label,
    RichLog,
    Select,
    SelectionList,
    Static,
)
from textual.widgets.selection_list import Selection

from .. import keys
from ..curves import CURVES
from . import envelope
from . import keyring as kr

_ECC_SUFFIX = ".ecc"
_CURVE_CHOICES = [name for name in CURVES if name != "toy"]


# --- modal screens -------------------------------------------------------

class GenerateIdentityModal(ModalScreen[tuple | None]):
    """Collect a name, curve and optional passphrase for a new identity."""

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Generate identity", classes="title")
            yield Input(placeholder="name", id="name")
            yield Select(
                [(c, c) for c in _CURVE_CHOICES],
                value=_CURVE_CHOICES[0],
                id="curve",
                allow_blank=False,
            )
            yield Input(placeholder="passphrase (optional)", password=True, id="pass")
            with Horizontal(classes="buttons"):
                yield Button("Create", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        name = self.query_one("#name", Input).value.strip()
        curve = self.query_one("#curve", Select).value
        passphrase = self.query_one("#pass", Input).value or None
        if not name:
            self.notify("name is required", severity="error")
            return
        self.dismiss((name, curve, passphrase))


class ImportContactModal(ModalScreen[tuple | None]):
    """Collect a name and a portable public key string."""

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Import contact", classes="title")
            yield Input(placeholder="name", id="name")
            yield Input(placeholder="eccvault1:<curve>:<hex>", id="key")
            with Horizontal(classes="buttons"):
                yield Button("Import", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        name = self.query_one("#name", Input).value.strip()
        key = self.query_one("#key", Input).value.strip()
        if not name or not key:
            self.notify("name and key are required", severity="error")
            return
        self.dismiss((name, key))


class EncryptModal(ModalScreen[tuple | None]):
    """Choose recipients (multi-select) and an optional signer."""

    def __init__(self, recipients: list[str], signers: list[str]) -> None:
        super().__init__()
        self._recipients = recipients
        self._signers = signers

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label("Encrypt to...", classes="title")
            yield SelectionList[str](
                *[Selection(r, r) for r in self._recipients], id="recipients"
            )
            yield Label("Sign with (optional):")
            yield Select(
                [("(do not sign)", "__none__")] + [(s, s) for s in self._signers],
                value="__none__",
                id="signer",
                allow_blank=False,
            )
            with Horizontal(classes="buttons"):
                yield Button("Encrypt", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
            return
        chosen = list(self.query_one("#recipients", SelectionList).selected)
        signer = self.query_one("#signer", Select).value
        if not chosen:
            self.notify("select at least one recipient", severity="error")
            return
        self.dismiss((chosen, None if signer == "__none__" else signer))


class PassphraseModal(ModalScreen[str | None]):
    def __init__(self, name: str) -> None:
        super().__init__()
        self._name = name

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(f"Passphrase for '{self._name}'", classes="title")
            yield Input(password=True, id="pass")
            with Horizontal(classes="buttons"):
                yield Button("Unlock", variant="primary", id="ok")
                yield Button("Cancel", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        if event.button.id == "cancel":
            self.dismiss(None)
        else:
            self.dismiss(self.query_one("#pass", Input).value)


class TextModal(ModalScreen[None]):
    """Show a block of read-only text (e.g. an exported public key)."""

    def __init__(self, title: str, body: str) -> None:
        super().__init__()
        self._title = title
        self._body = body

    def compose(self) -> ComposeResult:
        with Vertical(id="dialog"):
            yield Label(self._title, classes="title")
            yield Static(self._body, id="body")
            yield Button("Close", variant="primary", id="cancel")

    def on_button_pressed(self, event: Button.Pressed) -> None:
        self.dismiss(None)


# --- main app ------------------------------------------------------------

class VaultApp(App[None]):
    CSS = """
    #panes { height: 1fr; }
    #keyring, #files { width: 1fr; border: round $primary; padding: 0 1; }
    #log { height: 10; border: round $secondary; padding: 0 1; }
    DataTable { height: 1fr; }
    #dialog { background: $panel; border: thick $primary; padding: 1 2; width: 70; height: auto; }
    .title { text-style: bold; color: $accent; }
    .buttons { height: auto; align: right middle; padding-top: 1; }
    .buttons Button { margin-left: 1; }
    SelectionList { height: 8; }
    """

    BINDINGS = [
        ("g", "generate", "Gen identity"),
        ("i", "import_contact", "Import"),
        ("x", "export", "Export pub"),
        ("e", "encrypt", "Encrypt"),
        ("d", "decrypt", "Decrypt"),
        ("enter", "inspect", "Inspect"),
        ("r", "refresh", "Refresh"),
        ("q", "quit", "Quit"),
    ]

    def __init__(self, ring: kr.Keyring, workdir: Path | None = None) -> None:
        super().__init__()
        self.ring = ring
        self.workdir = Path(workdir) if workdir else Path.cwd()
        self._ident_names: list[str] = []
        self._contact_names: list[str] = []
        self._files: list[Path] = []

    def compose(self) -> ComposeResult:
        yield Header(show_clock=True)
        with Horizontal(id="panes"):
            with Vertical(id="keyring"):
                yield Label("[b]Keyring[/b]")
                yield DataTable(id="keys_table", cursor_type="row")
            with Vertical(id="files"):
                yield Label(f"[b]Files[/b]  {self.workdir}")
                yield DataTable(id="files_table", cursor_type="row")
        yield RichLog(id="log", highlight=True, markup=True)
        yield Footer()

    def on_mount(self) -> None:
        kt = self.query_one("#keys_table", DataTable)
        kt.add_columns("kind", "name", "curve", "fingerprint")
        ft = self.query_one("#files_table", DataTable)
        ft.add_columns("file", "status")
        self.title = "ecc-vault"
        self.sub_title = str(self.workdir)
        self._refresh()
        self.log_line("[dim]Ready. g: generate  i: import  e: encrypt  d: decrypt  enter: inspect[/dim]")

    # --- helpers ---------------------------------------------------------

    def log_line(self, text: str) -> None:
        self.query_one("#log", RichLog).write(text)

    def _short(self, fp: str) -> str:
        return fp[:20] + "..."

    def _refresh(self) -> None:
        kt = self.query_one("#keys_table", DataTable)
        kt.clear()
        self._ident_names = []
        self._contact_names = []
        for info in self.ring.list_identities():
            tag = "id*" if info.encrypted else "id"
            kt.add_row(tag, info.name, info.curve_name, self._short(info.fingerprint))
            self._ident_names.append(info.name)
        for contact in self.ring.list_contacts():
            kt.add_row("contact", contact.name, contact.curve.name, self._short(contact.fingerprint))
            self._contact_names.append(contact.name)

        ft = self.query_one("#files_table", DataTable)
        ft.clear()
        self._files = []
        for path in sorted(self.workdir.iterdir()):
            if not path.is_file():
                continue
            status = self._file_status(path)
            ft.add_row(path.name, status)
            self._files.append(path)

    def _file_status(self, path: Path) -> str:
        if path.suffix != _ECC_SUFFIX:
            return "plaintext"
        try:
            info = envelope.inspect(path.read_bytes())
        except envelope.VaultError:
            return "unknown"
        parts = [f"enc->{len(info.recipient_fingerprints)}"]
        if info.signed:
            parts.append("signed-ok" if info.signature_valid else "signed-BAD")
        return " ".join(parts)

    def _selected_file(self) -> Path | None:
        ft = self.query_one("#files_table", DataTable)
        if ft.cursor_row is None or ft.cursor_row >= len(self._files):
            return None
        return self._files[ft.cursor_row]

    def _selected_key_name(self) -> str | None:
        kt = self.query_one("#keys_table", DataTable)
        if kt.cursor_row is None:
            return None
        row = kt.get_row_at(kt.cursor_row)
        return str(row[1])

    def _with_identity(self, name: str, then) -> None:
        """Load an identity, pushing a passphrase modal if it is locked."""
        try:
            then(self.ring.load_identity(name))
            return
        except kr.LockedIdentityError:
            pass

        def cb(passphrase: str | None) -> None:
            if not passphrase:
                return
            try:
                then(self.ring.load_identity(name, passphrase=passphrase))
            except kr.LockedIdentityError:
                self.log_line("[red]wrong passphrase[/red]")

        self.push_screen(PassphraseModal(name), cb)

    # --- actions ---------------------------------------------------------

    def action_refresh(self) -> None:
        self._refresh()
        self.log_line("[dim]refreshed[/dim]")

    def action_generate(self) -> None:
        def cb(result: tuple | None) -> None:
            if not result:
                return
            name, curve_name, passphrase = result
            try:
                info = self.ring.create_identity(name, CURVES[curve_name], passphrase=passphrase)
            except kr.KeyringError as exc:
                self.log_line(f"[red]{exc}[/red]")
                return
            lock = " (passphrase-protected)" if info.encrypted else ""
            self.log_line(f"[green]created identity[/green] {info.name} on {info.curve_name}{lock}")
            self.log_line(f"  fingerprint {info.fingerprint}")
            self._refresh()

        self.push_screen(GenerateIdentityModal(), cb)

    def action_import_contact(self) -> None:
        def cb(result: tuple | None) -> None:
            if not result:
                return
            name, key = result
            try:
                contact = self.ring.import_contact(name, key)
            except kr.KeyringError as exc:
                self.log_line(f"[red]{exc}[/red]")
                return
            self.log_line(f"[green]imported contact[/green] {contact.name} {self._short(contact.fingerprint)}")
            self._refresh()

        self.push_screen(ImportContactModal(), cb)

    def action_export(self) -> None:
        name = self._selected_key_name()
        if not name:
            self.log_line("[yellow]select an identity or contact first[/yellow]")
            return
        try:
            public = self.ring.resolve_public(name)
        except kr.KeyringError as exc:
            self.log_line(f"[red]{exc}[/red]")
            return
        text = kr.encode_public(public)
        self.log_line(f"[green]public key for {name}:[/green] {text}")
        self.push_screen(TextModal(f"Public key: {name}", text))

    def action_encrypt(self) -> None:
        path = self._selected_file()
        if path is None:
            self.log_line("[yellow]select a file to encrypt[/yellow]")
            return
        if path.suffix == _ECC_SUFFIX:
            self.log_line("[yellow]that file is already encrypted[/yellow]")
            return
        recipients = self._ident_names + self._contact_names
        if not recipients:
            self.log_line("[yellow]no keys available — generate or import one first[/yellow]")
            return

        def cb(result: tuple | None) -> None:
            if not result:
                return
            recipient_names, signer_name = result
            try:
                pubs = [self.ring.resolve_public(n) for n in recipient_names]
            except kr.KeyringError as exc:
                self.log_line(f"[red]{exc}[/red]")
                return
            curve = pubs[0].curve
            if any(p.curve.name != curve.name for p in pubs):
                self.log_line("[red]all recipients must share one curve[/red]")
                return
            if signer_name:
                self._with_identity(
                    signer_name, lambda kp: self._do_encrypt(path, pubs, kp, recipient_names, signer_name)
                )
            else:
                self._do_encrypt(path, pubs, None, recipient_names, None)

        self.push_screen(EncryptModal(recipients, self._ident_names), cb)

    def _do_encrypt(self, path, pubs, signer, recipient_names, signer_name) -> None:
        if signer is not None and signer.curve.name != pubs[0].curve.name:
            self.log_line("[red]signer's curve must match recipients'[/red]")
            return
        blob = envelope.encrypt(pubs[0].curve, path.read_bytes(), pubs, signer=signer)
        out = path.with_name(path.name + _ECC_SUFFIX)
        out.write_bytes(blob)
        sig = f", signed by {signer_name}" if signer_name else ""
        self.log_line(f"[green]encrypted[/green] {path.name} -> {out.name} (to {', '.join(recipient_names)}{sig})")
        self._refresh()

    def action_decrypt(self) -> None:
        path = self._selected_file()
        if path is None or path.suffix != _ECC_SUFFIX:
            self.log_line("[yellow]select a .ecc file to decrypt[/yellow]")
            return
        try:
            info = envelope.inspect(path.read_bytes())
        except envelope.VaultError as exc:
            self.log_line(f"[red]{exc}[/red]")
            return
        name = self.ring.find_identity_for_fingerprints(info.recipient_fingerprints)
        if not name:
            self.log_line("[red]no identity in your keyring can open this file[/red]")
            return
        self._with_identity(name, lambda kp: self._do_decrypt(path, kp, info))

    def _do_decrypt(self, path, kp, info) -> None:
        try:
            plaintext = envelope.decrypt(path.read_bytes(), kp)
        except envelope.VaultError as exc:
            self.log_line(f"[red]{exc}[/red]")
            return
        if info.signed:
            label = self.ring.name_for_fingerprint(info.signer_fingerprint or "") or "unknown"
            if info.signature_valid:
                self.log_line(f"  [green]signature OK[/green] by {label}")
            else:
                self.log_line(f"  [red]signature INVALID[/red] (claimed {label})")
        out = path.with_suffix("") if path.suffix == _ECC_SUFFIX else path.with_name(path.name + ".dec")
        out.write_bytes(plaintext)
        self.log_line(f"[green]decrypted[/green] {path.name} -> {out.name}")
        self._refresh()

    def action_inspect(self) -> None:
        path = self._selected_file()
        if path is None or path.suffix != _ECC_SUFFIX:
            self.log_line("[yellow]select a .ecc file to inspect[/yellow]")
            return
        try:
            info = envelope.inspect(path.read_bytes())
        except envelope.VaultError as exc:
            self.log_line(f"[red]{exc}[/red]")
            return
        self.log_line(f"[b]{path.name}[/b]  curve={info.curve} v{info.version} body={info.body_size}B")
        for fp in info.recipient_fingerprints:
            who = self.ring.name_for_fingerprint(fp) or "unknown"
            self.log_line(f"    recipient: {who} ({self._short(fp)})")
        if info.signed:
            who = self.ring.name_for_fingerprint(info.signer_fingerprint or "") or "unknown"
            state = "[green]valid[/green]" if info.signature_valid else "[red]INVALID[/red]"
            self.log_line(f"    signature: {state} by {who}")
        else:
            self.log_line("    signature: none")


def run(ring: kr.Keyring, workdir: Path | None = None) -> None:
    """Launch the TUI."""
    VaultApp(ring, workdir=workdir).run()
