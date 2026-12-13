# Creates a Desktop shortcut that starts the local dashboard.
# Usage: powershell -ExecutionPolicy Bypass -File .\scripts\create_shortcut.ps1
$ErrorActionPreference = "Stop"

$repo = Split-Path -Parent $PSScriptRoot
$target = Join-Path $repo "run.bat"
if (-not (Test-Path $target)) {
    throw "run.bat not found at $target"
}

$desktop = [Environment]::GetFolderPath("Desktop")
$link = Join-Path $desktop "Home Threat Hunter.lnk"
$shell = New-Object -ComObject WScript.Shell
$shortcut = $shell.CreateShortcut($link)
$shortcut.TargetPath = $target
$shortcut.WorkingDirectory = $repo
$shortcut.Description = "Start the Home Threat Hunter local dashboard"
$shortcut.IconLocation = (Join-Path $repo ".venv\Scripts\python.exe") + ",0"
$shortcut.WindowStyle = 7  # minimized console; the browser opens normally
$shortcut.Save()

Write-Host "Created $link"
Write-Host "Target: $target"
