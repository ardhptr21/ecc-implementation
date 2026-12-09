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
| `chat [HOST] [--listen] [--as ID]` | encrypted chat; no host = auto-discover |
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

## Chat (online, same network)

Two people on the same network can chat with end-to-end encryption, and they
**find each other automatically** — no IP addresses to type.

```powershell
# on each machine, just run:
uv run ecc-vault chat
```

The first run asks you to register a profile (a name + key pair). After that,
`chat` opens a **lobby** that lists everyone else running ecc-vault on the
network (via mDNS/zeroconf, like AirDrop). Pick a peer and it connects; if they
pick you first, you drop straight into the chat. Each peer shows as *verified*
(fingerprint matches a known contact) or *new*.

Just want to see who's online?

```powershell
uv run ecc-vault discover
```

Manual connection still works if you'd rather not use discovery:

```powershell
uv run ecc-vault chat --listen          # one side waits
uv run ecc-vault chat 192.168.1.42      # other side dials the IP
```

How it works:

- **Discovery:** each instance advertises an `_eccvault._tcp` mDNS service
  carrying its name, port and public key, and browses for others. Peers appear
  in the lobby without any manual configuration.
- **Key agreement:** each side sends its identity public key; the session key
  is derived by *static* ECDH — `HKDF(ECDH(my_private, peer_public))`. No key
  material crosses the wire, only public keys.
- **Messages:** every message is ECDSA-signed by the sender, then encrypted
  with AES-256-GCM under the session key. The receiver shows a live `✓`/`✗`
  signature check on each line.
- **Anti-MITM:** the inspector pane shows both fingerprints and the session-key
  fingerprint — confirm they match on both screens (out-of-band) to rule out a
  man-in-the-middle, exactly as Signal/SSH do.
- **Demo:** type `/forge <message>` to send a deliberately corrupted signature
  and watch the receiver flag it `✗ FORGED` — the encryption still succeeds, but
  the ECDSA layer catches the forgery.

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
    chat.py       encrypted chat protocol (asyncio)
    chat_tui.py   Textual chat UI + discovery lobby
    discovery.py  LAN peer discovery (mDNS/zeroconf)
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
- Chat uses static ECDH, so there is **no forward secrecy** (a leaked identity
  key exposes past sessions); authentication relies on out-of-band fingerprint
  verification. Ephemeral/authenticated ECDH would be the natural next step.

For protecting real data, use a vetted library. For *understanding how ECC
works*, that's exactly the point here.
