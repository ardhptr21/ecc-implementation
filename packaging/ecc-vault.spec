# -*- mode: python ; coding: utf-8 -*-
"""PyInstaller spec: build a single-file, self-contained ecc-vault binary.

Run from the project root:
    uv run --with pyinstaller pyinstaller packaging/ecc-vault.spec --noconfirm
"""

import os

from PyInstaller.utils.hooks import collect_all, collect_submodules

datas = []
binaries = []
hiddenimports = []

# Pull in package data (Textual CSS, etc.) and submodules for libraries that
# PyInstaller's static analysis does not fully trace on its own.
for package in ("textual", "zeroconf", "ifaddr", "rich", "typer", "click"):
    pkg_datas, pkg_binaries, pkg_hidden = collect_all(package)
    datas += pkg_datas
    binaries += pkg_binaries
    hiddenimports += pkg_hidden

# Our own package imports several submodules lazily (inside command functions),
# so collect them explicitly.
hiddenimports += collect_submodules("ecc")

a = Analysis(
    [os.path.join(SPECPATH, "entry.py")],
    pathex=[],
    binaries=binaries,
    datas=datas,
    hiddenimports=hiddenimports,
    hookspath=[],
    hooksconfig={},
    runtime_hooks=[],
    excludes=["tkinter", "matplotlib", "pytest"],
    noarchive=False,
)

pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    a.binaries,
    a.datas,
    [],
    name="ecc-vault",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    runtime_tmpdir=None,
    console=True,
    disable_windowed_traceback=False,
    argv_emulation=False,
    target_arch=None,
    codesign_identity=None,
    entitlements_file=None,
)
