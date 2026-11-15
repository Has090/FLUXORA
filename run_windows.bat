@echo off
REM FLUXORA — Entropy Quality Assessment & Key Generation Tool
REM Physical Entropy Conditioning & Key Vault Architecture
cd /d "%~dp0"
if not exist .venv (
    echo [1/3] Creating virtual environment...
    python -m venv .venv
    if errorlevel 1 (
        echo Python was not found. Install Python from python.org and tick "Add to PATH".
        pause
        exit /b 1
    )
    call .venv\Scripts\activate.bat
    python -m pip install --upgrade pip
    pip install -r requirements.txt
) else (
    call .venv\Scripts\activate.bat
)

REM Verify modern UI dependencies
python -c "import webview, fastapi, uvicorn" >nul 2>&1
if errorlevel 1 (
    echo Installing updated UI dependencies...
    pip install -r requirements.txt
)

echo Starting FLUXORA...
python main.py
if errorlevel 1 pause
