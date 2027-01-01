# PackageSentinel v0.3.2 — validation report (1 January 2027)

Research prototype. Platform validation incomplete; see BLOCKED rows.

## Environment actually used
Linux x86_64, kernel 7.0.0-58-generic, Python 3.12.3, root in Muse VM.
Present: clang, kernel BTF, cgroup v2, libbpf.so.1.
Missing: docker, podman, bpftool, bpftrace, firecracker, qemu, /dev/kvm,
/sys/fs/bpf, libbpf headers. Egress via proxy (pinned mode refuses proxies).

## Commands executed
```bash
PYTHONPATH=. python -m pytest        # 253 passed, 1 warning (44.59s)
ruff check packagesentinel tests     # All checks passed
python -m mypy packagesentinel       # 51 errors in 17 files (see below)
python -m packagesentinel.telemetry.loader --check   # backend: null
python -m build --wheel              # packagesentinel-0.3.2 wheel built
```

## Results
| Check | Status | Evidence |
|---|---|---|
| Unit/integration suite (253) | PASSED | pytest output above |
| Ruff | PASSED | clean |
| Wheel build | PASSED | packagesentinel-0.3.2-py3-none-any.whl |
| Live advisory BLOCK (durabletask 1.4.1) | PASSED | BLOCK 100, advisory_known_malicious |
| Live dep scan (requests 2.32.4) | PASSED* | REVIEW 55, fully_analyzed 4/4; *required DNS-pinning opt-out because this VM egresses via proxy — not counted as pinning validation |
| DNS pinning unit tests (fake resolver) | PASSED | 21 tests |
| DNS pinning live | BLOCKED | proxy egress; pinned mode refuses proxies by design |
| Docker sandbox | BLOCKED | docker/podman missing |
| eBPF load/attribution | BLOCKED | bpftool, libbpf headers, bpftrace missing; loader --check reports backend null honestly |
| Firecracker | BLOCKED | no /dev/kvm, no firecracker binary |
| Windows build/EXE/shims | NOT TESTED | no Windows host; procedure below |
| GitHub Actions CI | BLOCKED | workflow prepared, App cannot push workflows; CI has not run |
| Mypy | FAILED (non-blocking) | 51 errors / 17 files; worst: telemetry/loader.py 36, static_analyzer.py 14, diff.py 8 |

## Mypy detail
Errors are type-annotation issues (return types, Literal mismatches,
attr-defined on object), concentrated in loader.py/static_analyzer.py.
None suppressed. Fixing them is future work; CI keeps mypy non-blocking
until then, honestly labelled.

## Reproducible procedures for blocked tests
Linux worker (Ubuntu 22.04/24.04, disposable VM):
```bash
sudo apt install docker.io bpftool libbpf-dev bpftrace clang
ls /dev/kvm   # Firecracker additionally needs KVM + firecracker binary
git checkout v0.3.2-advanced-security
pip install -e ".[dev,ml]"
python -m packagesentinel.telemetry.loader --check
pytest -q
# then run a benign-package sandbox scan and verify cleanup/resource limits
```
Windows (PowerShell, from repo root):
```powershell
py -3.12 -m venv .venv
.\windows\build_windows.ps1
# launch built EXE, run benign scan (e.g. is-number 7.0.0), generate report,
# confirm eBPF/Docker features report unavailable, not fake-success
```
CI: add `.github/workflows/ci.yml` manually (supplied file), push, observe
the Actions run; only then claim CI status.

## Limitations
Unit tests ≠ infrastructure tests. Sandbox/eBPF/Firecracker/Windows/CI
remain unvalidated. PackageSentinel remains a research prototype.
