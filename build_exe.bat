@echo off
REM Builds a stand-alone Windows program:  dist\EntropyVault\EntropyVault.exe
REM Run run_windows.bat once first, so the .venv exists with all packages installed.
cd /d "%~dp0"
call .venv\Scripts\activate.bat
pyinstaller --noconfirm --clean --windowed --name EntropyVault ^
    --icon assets\icon.ico ^
    --add-data "assets;assets" ^
    --collect-all sounddevice ^
    --exclude-module pkg_resources --exclude-module PyQt6 --exclude-module PySide6 --exclude-module PySide2 --exclude-module tkinter ^
    main.py
echo.
echo Done. Start the program with  dist\EntropyVault\EntropyVault.exe
pause
