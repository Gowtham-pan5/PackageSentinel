# Cross-platform packaging (v0.3.3)
Linux: `linux/build_linux.sh` (PyInstaller onefile, 88MB incl. ML),
`linux/build_appimage.sh`, `linux/build_deb.sh`, smoke `linux/test_linux.sh`.
Launcher starts backend on 127.0.0.1:8765 (PACKAGESENTINEL_PORT to change),
health-checks it, Ctrl+C stops. `--cli` passes through to the CLI.
Windows: `windows/build_windows.ps1` builds PackageSentinel.exe (GUI) +
packagesentinel.exe (CLI) with PyInstaller; `windows/test_windows.ps1`
smoke-tests. NOT built/tested here — no Windows host; CI windows job does it.
External (never bundled): Docker, bpftrace/eBPF, Firecracker/KVM — detected
and reported unavailable when missing; verdicts stay fail-closed.
