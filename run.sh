#!/usr/bin/env bash
# Entropy Quality & Key Vault - one-command start for Linux / macOS.
# First run creates a virtual environment and installs the packages (needs internet once).
cd "$(dirname "$0")" || exit 1
if [ ! -d .venv ]; then
    echo "Creating virtual environment..."
    python3 -m venv .venv || { echo "python3 -m venv failed (Linux: sudo apt install python3-venv)"; exit 1; }
    . .venv/bin/activate
    python -m pip install --upgrade pip
    pip install -r requirements.txt
else
    . .venv/bin/activate
fi
exec python main.py
