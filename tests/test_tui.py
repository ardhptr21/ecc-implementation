"""Headless smoke tests for the Textual TUI."""

from __future__ import annotations

import asyncio

from textual.widgets import DataTable

from ecc import P256, keys
from ecc.vault import envelope
from ecc.vault import keyring as kr
from ecc.vault.tui import VaultApp


def _setup(tmp_path):
    ring = kr.Keyring(home=tmp_path / "kr")
    alice = ring.create_identity("alice", P256)
    workdir = tmp_path / "work"
    workdir.mkdir()
    # one encrypted (+signed) file addressed to alice
    kp = ring.load_identity("alice")
    blob = envelope.encrypt(P256, b"hello vault", [kp.public], signer=kp)
    (workdir / "note.txt.ecc").write_bytes(blob)
    return ring, workdir, alice


def test_tui_mounts_and_inspects(tmp_path):
    ring, workdir, alice = _setup(tmp_path)
    app = VaultApp(ring, workdir=workdir)

    async def go():
        async with app.run_test() as pilot:
            kt = app.query_one("#keys_table", DataTable)
            assert kt.row_count == 1  # alice
            ft = app.query_one("#files_table", DataTable)
            assert ft.row_count == 1  # the .ecc file
            # inspect the selected .ecc file (cursor starts at row 0)
            await pilot.press("enter")
            await pilot.pause()
            # refresh
            await pilot.press("r")
            await pilot.pause()

    asyncio.run(go())


def test_tui_opens_generate_modal(tmp_path):
    ring, workdir, _ = _setup(tmp_path)
    app = VaultApp(ring, workdir=workdir)

    async def go():
        async with app.run_test() as pilot:
            assert len(app.screen_stack) == 1
            await pilot.press("g")
            await pilot.pause()
            assert len(app.screen_stack) == 2  # modal is up
            app.pop_screen()
            await pilot.pause()

    asyncio.run(go())
