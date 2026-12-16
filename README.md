# ecc-vault

An encrypted peer-to-peer file drop for the local network, built on
**elliptic-curve cryptography**. Final project for a cryptography course.

People on the same network are **auto-discovered** — no IP addresses to type and
no keys to exchange first. Each file is encrypted to the recipient's public key
(hybrid ECIES) and signed (ECDSA), so unlike plain AirDrop/Snapdrop the transfer
is **end-to-end encrypted and authenticated**.

## What it demonstrates

- **ECC key generation** — private key `d`, public key `Q = d·G`
- **ECDH** — ephemeral Diffie-Hellman to derive a shared secret
- **Hybrid ECIES** — the shared secret (via HKDF) wraps a per-file AES-256-GCM key
- **ECDSA** — every file is signed and verified on arrival

### Cryptography used

The elliptic-curve operations — key generation, ECDH, and ECDSA — use the
[`cryptography`](https://cryptography.io) library's EC primitives, as do the
symmetric parts (AES-256-GCM, HKDF-SHA256, SHA-256). The code in `src/` is a set
of small, readable wrappers (`keys.py`, `ecdh.py`, `ecdsa.py`, `envelope.py`) so
the ECC data flow stays easy to follow and explain.

Curve: **NIST P-256** (`secp256r1`); secp256k1 is also supported.

## Setup

```powershell
uv sync
```

## Run it

On each machine, just run it — there are no subcommands:

```powershell
uv run ecc-vault
```

The first run creates your identity (a P-256 keypair) and keeps it under
`~/.ecc-vault`. You then see a live list of peers on the network; select one with
the arrow keys and Enter, pick a file, and it is sent. Incoming files are
decrypted, signature-checked, and saved to `./received`.

The right-hand **Transfers** pane logs every cryptographic step as it happens —
the DEK, the ephemeral ECDH, HKDF, AES-GCM key-wrap, and the signature — which is
handy for a demo. The shared secret printed on the sender and the receiver is
identical, which makes the Diffie-Hellman property visible.

### Options

| option | purpose |
|---|---|
| `--name NAME` | display name other peers see (default: your login name) |
| `--port PORT` | TCP port to receive on (default: 9999) |
| `--dir DIR` | where to save received files (default: `./received`) |
| `--home DIR` | where your identity key lives (default: `~/.ecc-vault`) |

To try it on a single machine, run two copies with separate identities and ports:

```powershell
uv run ecc-vault --home ./a --name ardhi --port 9999
```

```powershell
uv run ecc-vault --home ./b --name arul --port 9998
```

## Standalone binary (no Python needed)

For running or sharing without installing Python/uv, ecc-vault builds into a
single self-contained executable per OS.

- **Download:** grab the binary for your OS from the repo's **Releases** page
  (`ecc-vault-windows-x86_64.exe`, `ecc-vault-linux-x86_64`, or
  `ecc-vault-macos-arm64`) and run it directly.
- **Build it yourself:**

  ```powershell
  uv run --with pyinstaller pyinstaller packaging/ecc-vault.spec --noconfirm
  ```

  The binary lands in `dist/` (`dist/ecc-vault.exe` on Windows).

Binaries are built automatically by GitHub Actions
([`.github/workflows/build.yml`](.github/workflows/build.yml)) for Windows, Linux
and macOS on every push to `main`; pushing a version tag also publishes a Release:

```powershell
git tag v1.0.0
git push origin v1.0.0
```

## How discovery works

Each instance advertises an `_eccvault._tcp` mDNS service carrying its name, port
and public key, and browses for others — the same mechanism AirDrop/Chromecast
use. Because the advertisement includes the public key, a sender can encrypt to a
peer the moment it appears, with nothing imported ahead of time. mDNS adverts are
not authenticated, so for anything sensitive confirm the fingerprint before you
send — discovery is convenience, not trust.

## The wire envelope

Each file is wrapped in a small self-describing envelope before it goes over TCP:

```
MAGIC(9) | header_len(4) | header(JSON) | body(AES-256-GCM ciphertext)
```

1. A random 32-byte **DEK** encrypts the file body once with AES-256-GCM.
2. An **ephemeral ECDH** with the recipient's public key → HKDF → a KEK that
   wraps the DEK with AES-GCM. The recipient block stores the ephemeral public
   key, salt, nonce, and wrapped DEK.
3. An **ECDSA signature** over `canonical(header) ‖ ciphertext`, with the
   sender's public key embedded so verification is self-contained.

The receiver redoes the ECDH with its private key to recover the same KEK, unwraps
the DEK, decrypts the body, and checks the signature.

## Project layout

```
src/
  ecc.py          curves, keys, ECDH, ECDSA (via cryptography)
  symmetric.py    AES-GCM, HKDF (cryptography library)
  envelope.py     hybrid ECIES + wire format
  identity.py     your on-disk keypair
  discovery.py    LAN peer discovery (mDNS/zeroconf)
  drop.py         encrypted LAN file transfer
  drop_tui.py     the terminal UI
  cli.py          argument parsing / entry point
tests/            unit tests for keys, ECDH, ECDSA, the envelope, and transfers
```

## Tests

```powershell
uv run pytest
```

Covers key/SEC1 round-trips, ECDH, ECDSA, the envelope (round-trip, tamper
detection, signatures), the file transfer, and a headless UI smoke test.

## Limitations

This is a learning/demo app, not a hardened product:

- The identity private key is stored unencrypted in `~/.ecc-vault/identity.key`.
- There is no replay protection; a captured envelope could be re-sent.
- Peer discovery over mDNS is unauthenticated, so a spoofed advertisement could
  offer a wrong public key; confirm fingerprints before sending anything
  sensitive.

The underlying elliptic-curve and symmetric primitives come from the vetted
[`cryptography`](https://cryptography.io) library.
