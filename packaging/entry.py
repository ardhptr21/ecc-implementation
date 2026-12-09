"""PyInstaller entry point for the standalone ecc-vault binary."""

from ecc.vault.cli import run

if __name__ == "__main__":
    run()
