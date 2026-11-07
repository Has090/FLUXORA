#!/usr/bin/env bash
# Builds a stand-alone program for Linux / macOS:  dist/EntropyVault/EntropyVault
cd "$(dirname "$0")" || exit 1
. .venv/bin/activate
pyinstaller --noconfirm --clean --windowed --name EntropyVault \
    --icon assets/icon.png \
    --add-data "assets:assets" \
    --collect-all sounddevice \
    --exclude-module pkg_resources --exclude-module PyQt6 --exclude-module PySide6 --exclude-module PySide2 --exclude-module tkinter \
    main.py
echo "Done. Start the program with  dist/EntropyVault/EntropyVault"
