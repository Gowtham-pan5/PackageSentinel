param(
  [Parameter(Mandatory=$true)]
  [string]$PackageSentinelCli
)
$ErrorActionPreference = 'Stop'
$cli = (Resolve-Path $PackageSentinelCli).Path
$shimDir = Join-Path $env:LOCALAPPDATA 'PackageSentinel\shims'
New-Item -ItemType Directory -Force -Path $shimDir | Out-Null
Copy-Item $cli (Join-Path $shimDir 'packagesentinel.exe') -Force
Copy-Item (Join-Path $PSScriptRoot 'pip.cmd') (Join-Path $shimDir 'pip.cmd') -Force
Copy-Item (Join-Path $PSScriptRoot 'npm.cmd') (Join-Path $shimDir 'npm.cmd') -Force

$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
$parts = @($userPath -split ';' | Where-Object { $_ -and $_.TrimEnd('\\') -ne $shimDir.TrimEnd('\\') })
$newPath = (@($shimDir) + $parts) -join ';'
[Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
Write-Host "PackageSentinel managed-mode shims installed at: $shimDir"
Write-Warning 'Open a new terminal. This prototype blocks unsupported install forms and does not install packages on the Windows host, even after an ALLOW verdict.'
Write-Warning 'This PATH shim is not tamper-proof: python -m pip, absolute paths, other package managers, or a modified PATH can bypass it. Use managed-device policy for production enforcement.'
