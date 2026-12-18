<#
    Home Threat Hunter - environment setup.

    Creates a local virtual environment, installs the pinned dependencies and
    verifies that the native modules (yara-python, pywin32) import correctly.

    Usage:
        powershell -ExecutionPolicy Bypass -File .\setup.ps1

    This script does not need administrator rights and does not change any
    machine-wide security setting.
#>

[CmdletBinding()]
param(
    [string]$Python = "python",
    [switch]$Dev
)

$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $root

Write-Host "Home Threat Hunter setup" -ForegroundColor Cyan
Write-Host "Project: $root"

if (-not (Test-Path (Join-Path $root ".venv\Scripts\python.exe"))) {
    Write-Host "`n[1/4] Creating virtual environment (.venv)..." -ForegroundColor Yellow
    & $Python -m venv .venv
    if ($LASTEXITCODE -ne 0) { throw "Could not create the virtual environment. Is Python 3.12+ on PATH?" }
} else {
    Write-Host "`n[1/4] Virtual environment already exists, reusing it." -ForegroundColor Yellow
}

$venvPython = Join-Path $root ".venv\Scripts\python.exe"

Write-Host "[2/4] Upgrading pip..." -ForegroundColor Yellow
& $venvPython -m pip install --upgrade pip --quiet
if ($LASTEXITCODE -ne 0) { throw "Pip upgrade failed." }

Write-Host "[3/4] Installing pinned requirements..." -ForegroundColor Yellow
& $venvPython -m pip install -r (Join-Path $root "requirements.txt") --quiet
if ($LASTEXITCODE -ne 0) { throw "Dependency installation failed." }

if ($Dev) {
    Write-Host "      Installing development tools (pytest, ruff)..." -ForegroundColor Yellow
    & $venvPython -m pip install -r (Join-Path $root "requirements-dev.txt") --quiet
    if ($LASTEXITCODE -ne 0) { throw "Development dependency installation failed." }
}

Write-Host "[4/4] Verifying imports..." -ForegroundColor Yellow
& $venvPython -c "import fastapi, yara, psutil, win32crypt, keyring; print('  native modules OK')"
if ($LASTEXITCODE -ne 0) { throw "Module verification failed." }

& $venvPython -m hth.cli doctor
if ($LASTEXITCODE -ne 0) { throw "Environment check failed." }

Write-Host "`nSetup complete." -ForegroundColor Green
Write-Host "Start the app with:  .\run.bat"
