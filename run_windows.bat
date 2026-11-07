@echo off
REM Entropy Quality & Key Vault - one-click start for Windows.
REM First run creates a virtual environment and installs the packages (needs internet once).
cd /d "%~dp0"
if not exist .venv (
    echo Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Python was not found. Install Python 3.10-3.13 from python.org and tick "Add to PATH".
        pause
        exit /b 1
    )
    call .venv\Scripts\activate.bat
    python -m pip install --upgrade pip
    pip install -r requirements.txt
) else (
    call .venv\Scripts\activate.bat
)
python main.py
if errorlevel 1 pause
