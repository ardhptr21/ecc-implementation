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

## CLI quickstart

```powershell
uv run ecc-vault keygen alice
uv run ecc-vault keygen bob
uv run ecc-vault encrypt -r bob --sign alice secret.txt
uv run ecc-vault inspect secret.txt.ecc
uv run ecc-vault decrypt secret.txt.ecc
```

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
    tui.py        Textual TUI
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

For protecting real data, use a vetted library. For *understanding how ECC
works*, that's exactly the point here.
