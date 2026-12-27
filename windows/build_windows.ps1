$ErrorActionPreference = 'Stop'
Set-Location (Split-Path -Parent $PSScriptRoot)

py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --upgrade pip
.\.venv\Scripts\python.exe -m pip install -e ".[desktop,dev]"

# Single-file Windows GUI client and console CLI client.
.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --windowed --name PackageSentinel `
  --collect-all PySide6 windows\launch_gui.py

.\.venv\Scripts\pyinstaller.exe --noconfirm --clean --onefile --console --name packagesentinel `
  windows\launch_cli.py

Write-Host "Built: dist\PackageSentinel.exe and dist\packagesentinel.exe"
Write-Host "These are Windows clients only. The Linux API worker, Docker sandbox and eBPF tracer are hosted separately."
