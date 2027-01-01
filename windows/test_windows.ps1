$ErrorActionPreference = 'Stop'
# Run on real Windows after windows\build_windows.ps1
.\dist\packagesentinel.exe --help
Start-Process .\dist\PackageSentinel.exe
Start-Sleep -Seconds 5
Invoke-RestMethod http://127.0.0.1:8765/health
Write-Host "Check: health ok, eBPF/Firecracker reported unavailable (Linux-only), then close the app."
