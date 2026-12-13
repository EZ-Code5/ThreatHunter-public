@echo off
setlocal
cd /d "%~dp0"

if not exist ".venv\Scripts\python.exe" (
    echo Virtual environment not found.
    echo Run:  powershell -ExecutionPolicy Bypass -File .\setup.ps1
    exit /b 1
)

rem Starts the local dashboard on 127.0.0.1 and opens the default browser.
".venv\Scripts\python.exe" -m hth.cli serve --open %*
