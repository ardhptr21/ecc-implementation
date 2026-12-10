import argparse
from pathlib import Path

from . import identity as ident


def run():
    parser = argparse.ArgumentParser(
        prog="ecc-vault",
        description="Encrypted peer-to-peer file drop over the local network, "
        "built on a from-scratch elliptic-curve implementation.",
    )
    parser.add_argument(
        "--name",
        help="Display name other peers see (default: your login name).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=9999,
        help="TCP port to receive files on (default: 9999).",
    )
    parser.add_argument(
        "--dir",
        dest="directory",
        help="Where to save received files (default: ./received).",
    )
    parser.add_argument(
        "--home",
        help="Where your identity key is stored (default: ~/.ecc-vault).",
    )
    args = parser.parse_args()

    me = ident.load_or_create(home=args.home, name=args.name)
    received_dir = Path(args.directory) if args.directory else Path.cwd() / "received"

    from .drop_tui import run as run_drop

    run_drop(me, host="0.0.0.0", port=args.port, received_dir=received_dir)


if __name__ == "__main__":
    run()
