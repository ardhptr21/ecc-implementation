# ecc-vault

An encrypted file vault built on a **from-scratch elliptic-curve cryptography
implementation**, with a command-line interface and a full-screen terminal UI.
Final project for a cryptography course.

Encrypt a file to one or more recipients' public keys, optionally sign it, and
decrypt it with your private key — conceptually like `age`/PGP, but the elliptic
curve math is our own code.

## What it demonstrates

- **ECC key generation** — private key `d`, public key `Q = d·G`
- **ECDH** — ephemeral Diffie-Hellman to derive a shared secret
- **Hybrid ECIES** — the shared secret (via HKDF) wraps a per-file AES-256-GCM key
- **Multi-recipient encryption** — one ciphertext, many recipients
- **ECDSA** — sign/verify for authenticity (in-envelope and as detached `.sig`)

### From-scratch vs. library

All **elliptic-curve math is our own implementation** (`src/ecc/`): field
arithmetic, the group law, key generation, ECDH, and ECDSA. Only the standard
**non-ECC** primitives — AES-256-GCM, HKDF-SHA256, SHA-256, scrypt — use the
[`cryptography`](https://cryptography.io) library, which is also used in the
test suite to **cross-validate** that our keygen, ECDH, and ECDSA interoperate
with a reference implementation.

Default curve: **NIST P-256** (also supports secp256k1).

## Setup

```powershell
uv sync
```

## Standalone binary (no Python needed)

For running or sharing without installing Python/uv, ecc-vault builds into a
single self-contained executable per OS.

- **Download:** grab the binary for your OS from the repo's **Releases** page
  (`ecc-vault-windows-x86_64.exe`, `ecc-vault-linux-x86_64`, or
  `ecc-vault-macos-arm64`), then run it directly — e.g. `./ecc-vault --help`.
- **Build it yourself:**

  ```powershell
  uv run --with pyinstaller pyinstaller packaging/ecc-vault.spec --noconfirm
  ```

  The binary lands in `dist/` (`dist/ecc-vault.exe` on Windows).

Binaries are built automatically by GitHub Actions
([`.github/workflows/build.yml`](.github/workflows/build.yml)) for Windows,
Linux and macOS on every push to `main`; pushing a version tag also publishes a
Release:

```powershell
git tag v1.0.0
git push origin v1.0.0
```

## CLI quickstart

```powershell
uv run ecc-vault keygen alice
uv run ecc-vault keygen bob
uv run ecc-vault encrypt -r bob --sign alice secret.txt
uv run ecc-vault inspect secret.txt.ecc
uv run ecc-vault decrypt secret.txt.ecc
```

Add `-v`/`--verbose` to `encrypt` or `decrypt` to print every step of the process
— DEK generation, the ephemeral ECDH, HKDF, AES-GCM, and signing/verification —
which is handy for a demo. The `drop` UI shows the same steps live in its
transfer log. The matching ECDH shared secret on both sides makes the
Diffie-Hellman property visible.

Encrypt to several recipients at once, and share public keys between keyrings:

```powershell
uv run ecc-vault encrypt -r bob -r carol memo.txt
uv run ecc-vault keys export alice
uv run ecc-vault keys import alice "eccvault1:P-256:02ab...."
```

Detached document signing (verifies authenticity + integrity):

```powershell
uv run ecc-vault sign -i alice contract.pdf
uv run ecc-vault verify contract.pdf
```

Protect a private key with a passphrase (sealed with scrypt + AES-GCM):

```powershell
uv run ecc-vault keygen dave --encrypt
```

### Commands

| command | purpose |
|---|---|
| `keygen NAME [--curve] [--encrypt]` | create an identity |
| `keys list` | show identities and contacts |
| `keys export NAME` / `keys import NAME KEY` | share/receive public keys |
| `encrypt -r NAME... [--sign ID] FILE` | hybrid-encrypt a file |
| `decrypt FILE.ecc [-i ID]` | decrypt (auto-detects your identity) and check signature |
| `inspect FILE.ecc` | show envelope metadata without decrypting |
| `sign -i ID FILE` / `verify FILE` | detached ECDSA signatures |
| `drop [--dir DIR] [--as ID]` | send/receive files with auto-discovered peers |
| `discover` | list ecc-vault peers on the network |

## TUI

Run with no subcommand to open the terminal UI:

```powershell
uv run ecc-vault
```

Left pane: your keyring. Right pane: files in the current directory with their
encryption status. Bottom: a crypto-inspector log.

Keys: `g` generate identity · `i` import contact · `x` export public key ·
`e` encrypt · `d` decrypt · `enter` inspect · `r` refresh · `q` quit.

The keyring lives in `$ECC_VAULT_HOME` (default `~/.ecc-vault`), or pass
`--home DIR`.

## Send files over the network (drop)

Share files with people on the same network — they are **auto-discovered**, so
there are no IP addresses to type and no keys to import first. Each file is
encrypted to the recipient's public key (hybrid ECIES) and signed, so unlike
plain AirDrop/Snapdrop the transfer is **end-to-end encrypted**.

On each machine:

```powershell
uv run ecc-vault drop
```

The first run registers your profile. Then you see a live list of peers on the
network; select one (arrow keys + Enter), pick a file, and it is sent. Incoming
files are decrypted, signature-checked, and saved to `./received` (change with
`--dir`). Each received file shows who sent it and a ✓/✗ signature check.

The recipient need not be a saved contact — their public key comes from their
network advertisement. For anything sensitive, confirm the fingerprint, since
mDNS adverts are not authenticated.

Just want to see who's on the network?

```powershell
uv run ecc-vault discover
```

How discovery works: each instance advertises an `_eccvault._tcp` mDNS service
carrying its name, port and public key, and browses for others — the same
mechanism AirDrop/Chromecast use. Because the advertisement includes the public
key, a discovered peer shows as *verified* (fingerprint matches a known contact)
or *new* before you send anything. mDNS adverts are not authenticated, so
fingerprint confirmation still matters — discovery is convenience, not trust.

## The `.ecc` envelope

```
MAGIC(9) | header_len(4) | header(JSON) | body(AES-256-GCM ciphertext)
```

1. A random 32-byte **DEK** encrypts the file body once with AES-256-GCM.
2. For each recipient: an **ephemeral ECDH** with their public key → HKDF → a
   KEK that wraps the DEK with AES-GCM. Each recipient block stores the
   ephemeral public key, salt, nonce, and wrapped DEK.
3. Optional **ECDSA signature** over `canonical(header) ‖ ciphertext`, with the
   signer's public key embedded so verification is self-contained.

## Project layout

```
src/ecc/
  field.py        modular arithmetic (inverse, sqrt)
  curve.py        Curve + Point, group law, scalar multiplication
  curves.py       secp256k1, P-256, a toy curve
  codec.py        SEC1 point/scalar encoding
  keys.py         key generation + serialization + fingerprints
  ecdh.py         Diffie-Hellman shared secret
  ecdsa.py        sign / verify
  symmetric.py    AES-GCM, HKDF (cryptography library)
  vault/
    envelope.py   hybrid ECIES + .ecc format
    keyring.py    on-disk identities and contacts
    cli.py        Typer CLI
    tui.py        Textual TUI (vault)
    discovery.py  LAN peer discovery (mDNS/zeroconf)
    drop.py       encrypted LAN file transfer
    drop_tui.py   Textual file-drop UI (the Snapdrop-style tool)
tests/            unit tests + cross-validation against `cryptography`
```

## Tests

```powershell
uv run pytest
```

Covers the group law, ECDH, ECDSA, SEC1 round-trips, the envelope
(round-trip, multi-recipient, tamper detection, signatures), the keyring, a
headless TUI smoke test, and interoperability with the `cryptography` library.

## Educational limitations

This is a learning implementation, not production crypto:

- Scalar multiplication is **not constant-time** (double-and-add leaks via
  timing/side channels); a real library uses constant-time ladders.
- Point/scalar validation is basic; no defense against invalid-curve or
  small-subgroup attacks beyond on-curve checks.
- ECDSA uses a random nonce (not RFC 6979 deterministic); nonce reuse or bias
  would leak the private key.
- Peer discovery over mDNS is unauthenticated, so a spoofed advertisement could
  offer a wrong public key; confirm fingerprints before sending anything
  sensitive over `drop`.

For protecting real data, use a vetted library. For *understanding how ECC
works*, that's exactly the point here.
