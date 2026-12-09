"""Command-line interface for ecc-vault (Typer).

Running ``ecc-vault`` with no subcommand launches the Textual TUI. Every
subcommand drives the same core (`envelope`, `keyring`) so the CLI and TUI
share one implementation.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Optional

import typer
from rich.console import Console
from rich.table import Table

from .. import codec, ecdsa, keys
from ..curves import get_curve
from . import envelope
from . import keyring as kr

app = typer.Typer(
    add_completion=False,
    help="Encrypted file vault built on a from-scratch ECC implementation.",
)
keys_app = typer.Typer(help="Manage identities and contacts.")
app.add_typer(keys_app, name="keys")

console = Console()
err = Console(stderr=True)


# --- shared helpers ------------------------------------------------------

@app.callback(invoke_without_command=True)
def _main(
    ctx: typer.Context,
    home: Optional[Path] = typer.Option(
        None, "--home", help="Keyring directory (default: $ECC_VAULT_HOME or ~/.ecc-vault)."
    ),
) -> None:
    ctx.obj = kr.Keyring(home=home)
    if ctx.invoked_subcommand is None:
        _launch_tui(ctx.obj)


def _ring(ctx: typer.Context) -> kr.Keyring:
    return ctx.obj


def _fail(message: str) -> None:
    err.print(f"[bold red]error:[/] {message}")
    raise typer.Exit(code=1)


def _load_identity(ring: kr.Keyring, name: str) -> keys.KeyPair:
    """Load an identity, prompting for a passphrase if it is protected."""
    try:
        return ring.load_identity(name)
    except kr.LockedIdentityError:
        passphrase = typer.prompt(f"passphrase for {name!r}", hide_input=True)
        try:
            return ring.load_identity(name, passphrase=passphrase)
        except kr.LockedIdentityError:
            _fail("wrong passphrase")
    except kr.KeyringError as exc:
        _fail(str(exc))


def _label(ring: kr.Keyring, fingerprint: str) -> str:
    name = ring.name_for_fingerprint(fingerprint)
    short = fingerprint[:16]
    return f"{name} ({short}...)" if name else f"unknown ({short}...)"


def _launch_tui(ring: kr.Keyring) -> None:
    try:
        from .tui import run as run_tui
    except Exception as exc:  # pragma: no cover - TUI optional at runtime
        _fail(f"could not start the TUI: {exc}\nUse 'ecc-vault --help' for commands.")
    run_tui(ring)


# --- identity / keys commands -------------------------------------------

@app.command()
def keygen(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Name for the new identity."),
    curve: str = typer.Option("P-256", "--curve", help="Curve name."),
    encrypt: bool = typer.Option(
        False, "--encrypt", help="Protect the private key with a passphrase."
    ),
) -> None:
    """Generate a new identity (private + public key pair)."""
    ring = _ring(ctx)
    try:
        crv = get_curve(curve)
    except ValueError as exc:
        _fail(str(exc))
    passphrase = None
    if encrypt:
        passphrase = typer.prompt("new passphrase", hide_input=True, confirmation_prompt=True)
    try:
        info = ring.create_identity(name, crv, passphrase=passphrase)
    except kr.KeyringError as exc:
        _fail(str(exc))
    console.print(f"[green]created identity[/] [bold]{info.name}[/] on {info.curve_name}")
    console.print(f"  fingerprint: {info.fingerprint}")
    if info.encrypted:
        console.print("  [yellow]private key is passphrase-protected[/]")


@keys_app.command("list")
def keys_list(ctx: typer.Context) -> None:
    """List identities and contacts in the keyring."""
    ring = _ring(ctx)
    idents = ring.list_identities()
    contacts = ring.list_contacts()

    table = Table(title="Identities (you hold the private key)")
    table.add_column("name", style="bold")
    table.add_column("curve")
    table.add_column("enc")
    table.add_column("fingerprint")
    for i in idents:
        table.add_row(i.name, i.curve_name, "yes" if i.encrypted else "", i.fingerprint[:24] + "...")
    console.print(table)

    ctable = Table(title="Contacts (public keys)")
    ctable.add_column("name", style="bold")
    ctable.add_column("curve")
    ctable.add_column("fingerprint")
    for c in contacts:
        ctable.add_row(c.name, c.curve.name, c.fingerprint[:24] + "...")
    console.print(ctable)


@keys_app.command("export")
def keys_export(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Identity or contact name."),
) -> None:
    """Print a contact's or identity's shareable public key string."""
    ring = _ring(ctx)
    try:
        public = ring.resolve_public(name)
    except kr.KeyringError as exc:
        _fail(str(exc))
    # Raw, unwrapped line so it can be piped/copied without corruption.
    typer.echo(kr.encode_public(public))


@keys_app.command("import")
def keys_import(
    ctx: typer.Context,
    name: str = typer.Argument(..., help="Name to file the contact under."),
    public: Optional[str] = typer.Argument(None, help="Portable public key string."),
    file: Optional[Path] = typer.Option(None, "--file", help="Read the key string from a file."),
) -> None:
    """Import a contact's public key."""
    ring = _ring(ctx)
    text = public
    if file is not None:
        text = file.read_text()
    if not text:
        _fail("provide a key string argument or --file")
    try:
        contact = ring.import_contact(name, text)
    except kr.KeyringError as exc:
        _fail(str(exc))
    console.print(f"[green]imported contact[/] [bold]{contact.name}[/]  {contact.fingerprint[:24]}...")


# --- encryption commands -------------------------------------------------

@app.command()
def encrypt(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="File to encrypt."),
    recipient: Optional[list[str]] = typer.Option(
        None, "-r", "--recipient", help="Recipient name (repeatable)."
    ),
    sign: Optional[str] = typer.Option(None, "--sign", help="Identity to sign with."),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Output path."),
) -> None:
    """Encrypt a file to one or more recipients (optionally signed)."""
    ring = _ring(ctx)
    if not recipient:
        _fail("at least one -r/--recipient is required")
    if not file.exists():
        _fail(f"no such file: {file}")

    try:
        pubs = [ring.resolve_public(r) for r in recipient]
    except kr.KeyringError as exc:
        _fail(str(exc))

    curve = pubs[0].curve
    if any(p.curve.name != curve.name for p in pubs):
        _fail("all recipients must be on the same curve")

    signer = None
    if sign:
        signer = _load_identity(ring, sign)
        if signer.curve.name != curve.name:
            _fail("signer's curve must match the recipients' curve")

    blob = envelope.encrypt(curve, file.read_bytes(), pubs, signer=signer)
    out = output or file.with_name(file.name + ".ecc")
    out.write_bytes(blob)

    console.print(f"[green]encrypted[/] {file} -> [bold]{out}[/]")
    console.print(f"  recipients: {', '.join(recipient)}")
    if signer:
        console.print(f"  signed by: {sign}")


@app.command()
def decrypt(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="The .ecc file to decrypt."),
    identity: Optional[str] = typer.Option(
        None, "-i", "--identity", help="Identity to decrypt with (auto-detected if omitted)."
    ),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Output path."),
) -> None:
    """Decrypt a .ecc file and verify its signature if present."""
    ring = _ring(ctx)
    if not file.exists():
        _fail(f"no such file: {file}")
    blob = file.read_bytes()

    try:
        info = envelope.inspect(blob)
    except envelope.VaultError as exc:
        _fail(str(exc))

    if identity:
        kp = _load_identity(ring, identity)
    else:
        name = ring.find_identity_for_fingerprints(info.recipient_fingerprints)
        if not name:
            _fail("no identity in your keyring matches this envelope's recipients")
        kp = _load_identity(ring, name)

    try:
        plaintext = envelope.decrypt(blob, kp)
    except envelope.VaultError as exc:
        _fail(str(exc))

    if info.signed:
        valid, signer_pub = envelope.verify_signature(blob)
        label = _label(ring, info.signer_fingerprint or "")
        if valid:
            console.print(f"  [green]signature OK[/] - signed by {label}")
        else:
            console.print(f"  [bold red]signature INVALID[/] - claimed signer {label}")

    out = output or (file.with_suffix("") if file.suffix == ".ecc" else file.with_name(file.name + ".dec"))
    out.write_bytes(plaintext)
    console.print(f"[green]decrypted[/] {file} -> [bold]{out}[/]")


@app.command()
def inspect(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="The .ecc file to inspect."),
) -> None:
    """Show an envelope's metadata without decrypting it."""
    ring = _ring(ctx)
    if not file.exists():
        _fail(f"no such file: {file}")
    try:
        info = envelope.inspect(file.read_bytes())
    except envelope.VaultError as exc:
        _fail(str(exc))

    console.print(f"[bold]{file}[/]")
    console.print(f"  curve: {info.curve}   version: {info.version}   body: {info.body_size} bytes")
    console.print("  recipients:")
    for fp in info.recipient_fingerprints:
        console.print(f"    - {_label(ring, fp)}")
    if info.signed:
        status = "[green]valid[/]" if info.signature_valid else "[red]INVALID[/]"
        console.print(f"  signature: {status}, by {_label(ring, info.signer_fingerprint or '')}")
    else:
        console.print("  signature: none")


# --- detached document signing ------------------------------------------

@app.command()
def sign(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="File to sign."),
    identity: str = typer.Option(..., "-i", "--identity", help="Signing identity."),
    output: Optional[Path] = typer.Option(None, "-o", "--output", help="Signature file (default: <file>.sig)."),
) -> None:
    """Create a detached ECDSA signature for a document."""
    ring = _ring(ctx)
    if not file.exists():
        _fail(f"no such file: {file}")
    kp = _load_identity(ring, identity)
    r, s = ecdsa.sign(kp.curve, kp.private, file.read_bytes())
    record = {
        "curve": kp.curve.name,
        "signer_public": codec.point_to_bytes(kp.public, compressed=True).hex(),
        "r": r,
        "s": s,
    }
    out = output or file.with_name(file.name + ".sig")
    out.write_text(json.dumps(record, indent=2))
    console.print(f"[green]signed[/] {file} -> [bold]{out}[/] (by {identity})")


@app.command()
def verify(
    ctx: typer.Context,
    file: Path = typer.Argument(..., help="The signed document."),
    signature: Optional[Path] = typer.Option(None, "-s", "--signature", help="Signature file (default: <file>.sig)."),
) -> None:
    """Verify a detached ECDSA signature."""
    ring = _ring(ctx)
    sig_path = signature or file.with_name(file.name + ".sig")
    if not file.exists():
        _fail(f"no such file: {file}")
    if not sig_path.exists():
        _fail(f"no such signature file: {sig_path}")

    record = json.loads(sig_path.read_text())
    curve = get_curve(record["curve"])
    public = keys.public_key_from_bytes(curve, bytes.fromhex(record["signer_public"]))
    valid = ecdsa.verify(public, file.read_bytes(), (record["r"], record["s"]))
    label = _label(ring, keys.fingerprint(public))
    if valid:
        console.print(f"[green]signature OK[/] - {file} signed by {label}")
    else:
        err.print(f"[bold red]signature INVALID[/] - {file}")
        raise typer.Exit(code=1)


def _pick_identity(ring: kr.Keyring, identity: Optional[str]) -> tuple[str, keys.KeyPair]:
    """Resolve the identity to use, registering a profile on first run."""
    if identity:
        return identity, _load_identity(ring, identity)
    idents = ring.list_identities()
    if len(idents) == 1:
        return idents[0].name, _load_identity(ring, idents[0].name)
    if not idents:
        console.print("[bold]Welcome![/] No profile yet — let's register one.")
        name = typer.prompt("choose a display name")
        try:
            ring.create_identity(name, get_curve("P-256"))
        except kr.KeyringError as exc:
            _fail(str(exc))
        console.print(f"[green]registered profile[/] [bold]{name}[/]")
        return name, _load_identity(ring, name)
    _fail("multiple identities — choose one with --as NAME")


@app.command()
def chat(
    ctx: typer.Context,
    peer: Optional[str] = typer.Argument(
        None, help="Host/IP to dial directly (omit to auto-discover peers)."
    ),
    listen: bool = typer.Option(False, "--listen", help="Wait for a direct incoming peer."),
    port: int = typer.Option(9999, "--port", help="TCP port."),
    identity: Optional[str] = typer.Option(None, "--as", help="Identity to chat as."),
) -> None:
    """End-to-end encrypted chat. With no host, auto-discovers peers on the LAN."""
    ring = _ring(ctx)
    if listen and peer:
        _fail("use either --listen or a peer host, not both")

    name, kp = _pick_identity(ring, identity)
    try:
        from .chat_tui import run as run_chat
    except Exception as exc:  # pragma: no cover - UI import guard
        _fail(f"could not start the chat UI: {exc}")

    if peer:
        run_chat(ring, kp, name, host=peer, port=port)
    elif listen:
        run_chat(ring, kp, name, listen=True, host="0.0.0.0", port=port)
    else:
        run_chat(ring, kp, name, discover=True, host="0.0.0.0", port=port)


@app.command()
def discover(
    ctx: typer.Context,
    seconds: float = typer.Option(5.0, "--seconds", help="How long to scan."),
    port: int = typer.Option(9999, "--port", help="Port to advertise."),
    identity: Optional[str] = typer.Option(None, "--as", help="Identity to advertise as."),
) -> None:
    """List ecc-vault peers currently on the network."""
    import time

    from .discovery import Discovery

    ring = _ring(ctx)
    name, kp = _pick_identity(ring, identity)
    scan = Discovery(name, kp, port)
    try:
        scan.start()
    except OSError as exc:
        _fail(f"discovery unavailable: {exc}")
    console.print(f"scanning for {seconds:g}s (advertising as [bold]{name}[/])...")
    try:
        time.sleep(seconds)
        peers = scan.peers()
    finally:
        scan.stop()

    if not peers:
        console.print("[yellow]no peers found[/]")
        return
    table = Table(title="Peers on the network")
    table.add_column("name", style="bold")
    table.add_column("address")
    table.add_column("port")
    table.add_column("status")
    for p in peers:
        known = ring.name_for_fingerprint(p.fingerprint)
        status = f"verified: {known}" if known else "new"
        table.add_row(p.name, p.address, str(p.port), status)
    console.print(table)


def run() -> None:
    """Console-script entry point."""
    app()


if __name__ == "__main__":
    run()
