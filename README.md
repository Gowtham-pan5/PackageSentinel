# PackageSentinel

**Version-aware package security analysis for npm and PyPI - research prototype v0.3.1**

PackageSentinel compares a candidate release (`N`) with its immediate predecessor (`N-1`), inspects source and metadata changes, installs both releases in isolated Linux sandboxes, compares eBPF-observed behaviour, calculates a heuristic risk score, and generates a line-level PDF evidence report.

> **Important safety boundary:** this is a research prototype. Its sandbox worker is Linux-only. It deliberately executes package installation scripts only inside a network-disabled, non-root Docker sandbox. It does **not** install the package on the developer's Windows host, even when a report says `ALLOW`. An approved-artifact installer and complete dependency-lock integration are not implemented yet. Missing evidence produces `REVIEW`, not a clean verdict.

## What is included

- Windows desktop client (`PackageSentinel.exe`) source and PyInstaller build script.
- CLI client (`packagesentinel.exe`) source for command-line workflows.
- FastAPI analysis service intended to run on a dedicated Linux worker.
- npm Registry and PyPI JSON API collectors.
- Immediate predecessor / candidate version pairing.
- Archive hash verification (PyPI SHA-256; npm SRI and legacy shasum where published).
- Bounded, in-memory ZIP/TAR inspection with archive path traversal checks.
- Static rule checks that report file path, line number, code snippet, severity, confidence, explanation and potential impact.
- Direct dependency metadata comparison.
- Disposable Docker sandbox installation tests for both ecosystems.
- Linux eBPF syscall tracing through `bpftrace` on the dedicated worker host.
- Runtime event comparison between `N-1` and `N`.
- Heuristic risk engine with `ALLOW`, `REVIEW`, `BLOCK` decisions.
- SQLite evidence store, JSON evidence and PDF report generation.
- OSV advisory check before download: known-malicious releases BLOCK without the artifact being downloaded.
- Transitive dependency resolution for PyPI and npm, wired into the report inventory and completeness gate.
- Offline wheelhouse builder and bubblewrap-isolated disposable install runner.
- eBPF probe (exec/connect/openat/unlinkat, cgroup-gated) with libbpf loader / bpftrace fallback; see `ebpf/README.md`.
- Calibrated Random Forest demo model (synthetic fixtures only, see `models/model_card.json`); advisory evidence only.
- Tenant-isolated production gateway with real job execution (`packagesentinel/production_gateway.py`).
- See `docs/IMPLEMENTATION_STATUS.md` for exactly what is implemented, what needs a worker VM, and what is still future work.
- Architecture: `docs/ARCHITECTURE.md`; HTTP APIs: `docs/API.md`; honest research limits: `docs/LIMITATIONS.md`; security model: `docs/SECURITY_MODEL.md`.
- Tests and an illustrative PDF report built from synthetic source text (not executed).

## Architecture

```text
Windows desktop client / CLI
          |
          | HTTPS + bearer token (TLS proxy required for remote use)
          v
PackageSentinel API on dedicated Linux analysis VM
          |
          +-- Registry collector + N / N-1 pairer
          +-- Archive verification + static line-level analysis
          +-- eBPF bpftrace session on the Linux worker host
          +-- Hardened, disposable Docker sandbox for each release
          +-- Runtime-difference + risk engine
          +-- SQLite evidence + PDF / JSON report
```

The eBPF program observes `execve`, `openat`, `connect`, and `unlinkat` syscall tracepoints. It records event metadata, not file contents or network payloads. It runs outside the untrusted package container on the dedicated analysis worker. The container itself receives no BPF capabilities.

## Requirements

### Windows user / desktop client

- Windows 10/11, 64-bit.
- The prebuilt client is not included because this workspace is Linux-based and cannot produce a genuine Windows PE executable. Use `windows/build_windows.ps1` on Windows to build it.
- Network access to your PackageSentinel API endpoint.

### Linux analysis worker

- A dedicated Ubuntu 24.04 LTS Linux VM (or another distribution with Python 3.11+).
- Python 3.11 or newer.
- Docker Engine.
- `bpftrace` and kernel tracepoint support, with the required host privileges.
- Internet access from the worker for package registry retrieval. Package execution containers have `--network=none`.
- At least 2 CPU cores and 4 GB RAM for a small demonstration worker. These are planning suggestions, not measured minimums.

Do not use a shared production host as the sandbox worker. For a public service, use a control plane plus one disposable VM/worker per job, strict quotas, tenant isolation, a job queue, network egress controls, audit logs and a TLS-terminating gateway.

For a detailed worker, Windows build, sandbox-only gate and eBPF verification walkthrough, see [`docs/TESTING_GUIDE.md`](docs/TESTING_GUIDE.md).

## Quick start: Linux worker

From the project root on a dedicated Ubuntu VM:

```bash
sudo bash deploy/bootstrap_ubuntu_worker.sh
```

Create a strong API token and start the worker bound to loopback:

```bash
export PACKAGESENTINEL_API_TOKEN='replace-this-with-a-long-random-secret'
sudo --preserve-env=PACKAGESENTINEL_API_TOKEN .venv/bin/packagesentinel server --host 127.0.0.1 --port 8765
```

The worker intentionally binds to loopback by default. For remote desktop clients, put it behind a TLS reverse proxy or private VPN, configure the token on the service, rate-limit requests, and do not expose the privileged worker directly to the public Internet.

Check the worker:

```bash
curl http://127.0.0.1:8765/health
```

Build the sandbox image manually if needed:

```bash
docker build -f deploy/Dockerfile.sandbox -t packagesentinel-sandbox:latest .
```

## Quick start: Windows development client

Build the Windows executable on a Windows machine (PowerShell):

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[desktop,dev]"
.\windows\build_windows.ps1
```

Expected outputs:

```text
dist\PackageSentinel.exe
dist\packagesentinel.exe
```

Set the API URL and token (use a protected secret store for real deployments):

```powershell
$env:PACKAGESENTINEL_API_URL = "https://your-private-worker.example"
$env:PACKAGESENTINEL_API_TOKEN = "your-worker-token"
```

Run the desktop application by launching `dist\PackageSentinel.exe`.

## CLI usage

PackageSentinel provides pip-like and npm-like command forms. These commands route the requested package to the analysis API and pause the requested install while the candidate and predecessor are inspected in the sandbox:

```bash
packagesentinel health
packagesentinel pip install pynum
packagesentinel pip install requests==2.32.4
packagesentinel npm install is-number
packagesentinel npm install express@4.18.3
packagesentinel npm install @scope/package@1.2.3
```

Equivalent explicit analysis commands remain available:

```bash
packagesentinel scan pypi requests
packagesentinel scan npm express --version 4.18.3
packagesentinel gate pypi requests==2.32.4
packagesentinel gate npm express@4.18.3
```

**Important prototype boundary:** `packagesentinel pip install ...` and `packagesentinel npm install ...` currently perform a sandbox-only gate and generate PDF/JSON reports. They do NOT install the package into the caller's project, even when the report says `ALLOW`. An `ALLOW` returns exit code 5 to make this explicit. `BLOCK` returns 3, `REVIEW` returns 4, and analysis/setup failure returns 2. The exact-artifact installer and complete interception of native `pip`/`npm` commands are not implemented yet.

## Experimental Windows command shims

The project includes `windows/enable_managed_mode.ps1` and basic `pip.cmd` / `npm.cmd` shims. They support only a single, explicit registry package argument, for example `pip install requests` or `npm install express@4.18.3`. Unsupported forms fail closed instead of silently continuing.

Enable them from an elevated or normal PowerShell session as appropriate for your user PATH:

```powershell
.\windows\enable_managed_mode.ps1 -PackageSentinelCli "C:\Path\To\packagesentinel.exe"
```

Open a new terminal after enabling.

**These shims are not complete or tamper-proof interception.** They do not cover `python -m pip`, venv-prepended PATHs, absolute paths to pip/npm, `npm ci`, package.json/lockfile installs, workspaces, multiple packages, local paths, pnpm, yarn, `npx`, or a user who changes PATH. The current prototype blocks unsupported shim forms but cannot stop every bypass. Do not market this as full-PC protection until package-manager proxy enforcement / managed-device controls and complete lockfile resolution have been implemented and tested.

## PDF report contents

The report generated for each analysis includes:

1. Package ecosystem, release pair, decision and heuristic score.
2. Artifact SHA-256 hashes and analysis completeness checks.
3. Static findings with rule ID, severity, confidence, file path, exact line number, relevant code line, what the line may do, potential impact, and whether it appears newly introduced in `N`.
4. Runtime differences from eBPF telemetry, including process, event type and observed target/path when available.
5. Direct dependency declaration changes.
6. Explicit limitations and missing evidence.

A runtime event does not always map to a source line. In that case the PDF identifies it as runtime evidence, not as a code-line finding. A file-open event records an access attempt; it does not prove that the read succeeded. A connect event in the network-disabled sandbox records an attempted connection, not a completed transmission.

## What the current decision means

- `BLOCK`: the heuristic score crossed the high-risk threshold.
- `REVIEW`: evidence is suspicious, ambiguous or incomplete. This is the default when required evidence is missing.
- `ALLOW`: only possible when the score is low and every required evidence flag is present.

The score is a transparent heuristic, **not a probability** and not a validated detection model. The optional Random Forest is an untrained baseline scaffold. Do not claim DySec-comparable accuracy or any measured performance until you have collected labelled, package-disjoint, time-aware data and run the planned experiments.

## Known prototype limitations

- Transitive dependency resolution is not complete. Direct dependency metadata is compared; when packages declare dependencies, `dependency_tree_complete` remains false and the decision cannot silently become `ALLOW`.
- Sandbox network is disabled. Packages that need build dependencies or remote downloads during install can fail; a failed install is `REVIEW`, not `ALLOW`.
- The worker runs one previous/candidate pair sequentially for this prototype. It is not yet a scalable multi-tenant cloud job scheduler.
- eBPF availability varies by kernel, distribution and permissions. If `bpftrace` does not attach and finish successfully, the report marks eBPF evidence missing.
- eBPF syscall metadata does not include complete network destination/payload inspection or prove file read success.
- Static rules are heuristic and will produce false positives and false negatives. Analysts must validate findings.
- The prototype deliberately does not install package files onto the developer host. A future approved-artifact installer must resolve the complete dependency tree, pin all artifact hashes, stage the exact tested artifacts, and handle build/install scripts without rerunning untrusted code on the host.
- Windows command shims are experimental, limited, and bypassable as described above.
- No cloud account, domain, TLS certificate or paid infrastructure is provisioned by this source bundle.

## Tests

From the project root:

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -m compileall -q packagesentinel
```

## Development and CI

```bash
python -m pip install -e ".[dev,ml]"
ruff check packagesentinel tests   # scoped config in pyproject.toml
python -m pytest -q
mypy packagesentinel               # lenient config; non-blocking in CI for now
```

GitHub Actions (`.github/workflows/ci.yml`) runs ruff and the full test
suite on Python 3.11 and 3.12 for pushes to `main` and pull requests, plus a
non-blocking mypy pass. CI does **not** cover the Docker sandbox execution
path, eBPF probe load/attach, Firecracker dispatch, or the Windows EXE/shims
— those need a dedicated Linux worker / Windows machine (see
`docs/IMPLEMENTATION_STATUS.md` and `docs/LIMITATIONS.md`). Ruff is
deliberately scoped to syntax + pyflakes until the pre-existing style
findings are cleaned up; widen `[tool.ruff.lint]` in `pyproject.toml` as
that happens.

The test suite exercises static detection, exact source line references, archive path traversal checks, version/runtime difference helpers, fail-closed risk policy, and PDF generation. It does not execute untrusted code on the developer host and does not prove sandbox hardening.

## Build an illustrative PDF without executing a package

```bash
python scripts/build_demo_report.py
```

This creates `reports/PackageSentinel_Illustrative_Report.pdf` from synthetic source text. The fixture is inspected, not executed. It is clearly labelled as illustrative, not a real malware verdict.

## Project structure

```text
PackageSentinel/
├── packagesentinel/
│   ├── api.py, cli.py, client.py, config.py, models.py
│   ├── desktop.py                # PySide6 tabbed desktop client
│   ├── ui/                       # verdict badge, dependency table, findings table, report history
│   ├── registry_collector.py, version_pairer.py
│   ├── registry/                 # npm and PyPI clients + artifact verification
│   ├── analysis/                 # archive, static, release diff, runtime risk, engine
│   ├── sandbox/                  # Docker runner, eBPF bpftrace program
│   ├── ml_model.py               # optional Random Forest baseline scaffold
│   ├── storage/                  # SQLite evidence store + report history queries
│   └── reporting/                # PDF report generator
├── demos/durabletask_mint_demo/  # standalone classroom demo (durabletask advisory)
├── deploy/                       # worker bootstrap and sandbox image
├── windows/                      # EXE build and experimental PATH shims
├── docs/                         # implementation status, security model, testing guide
├── tests/
├── scripts/build_demo_report.py
├── pyproject.toml, requirements.txt
└── README.md
```

## Desktop client

Tabs: Summary, Dependency inventory, Findings (file, line, severity, evidence), and Report history
(search, open, export PDF). Verdict colours: green ALLOW, yellow REVIEW, red BLOCK, grey INCOMPLETE.
"Load labeled sample data" shows a demo clearly marked as SAMPLE; it is never mixed with real results.
The dependency inventory shows only rows the engine returns; the engine does not populate it yet.

## Research references

- DySec GitHub repository: https://github.com/tanzirmehedi/DySec
- bpftrace documentation: https://bpftrace.org/docs
- Docker Engine security: https://docs.docker.com/engine/security/
