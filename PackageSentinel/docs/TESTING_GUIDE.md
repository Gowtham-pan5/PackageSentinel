# PackageSentinel prototype testing guide

This guide is for a controlled research demonstration. Package installation scripts are executed only inside the disposable Linux Docker sandbox. The Windows client does not install packages onto the developer's PC.

## 1. Prepare the Linux analysis worker

Use a dedicated Ubuntu 24.04 LTS VM (or another Linux distribution with Python 3.11+, Docker Engine and bpftrace). Do not use a personal workstation or a shared production host as the analysis worker.

Copy/extract the complete `PackageSentinel` project on that VM, then from the project root run:

```bash
sudo bash deploy/bootstrap_ubuntu_worker.sh
```

The bootstrap installs Docker and bpftrace, builds the trusted sandbox image, and installs PackageSentinel. It must be run on a dedicated worker because Docker administration and host eBPF tracing require elevated privileges.

Check prerequisites:

```bash
docker version
bpftrace --version
python3 --version
```

Check that Docker can run the sandbox image:

```bash
docker image inspect packagesentinel-sandbox:latest
```

## Linux Mint developer CLI setup

On the Linux Mint VM where you want to run the PackageSentinel command-line client, open the cloned project folder and install the CLI into a virtual environment:

```bash
python3 --version  # must be 3.11 or newer
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e .
```

With the PackageSentinel analysis API already running on the worker, the requested command forms are:

```bash
packagesentinel pip install pynum
packagesentinel npm install is-number
```

If your virtual environment is not activated, invoke the executable directly:

```bash
.venv/bin/packagesentinel pip install pynum
.venv/bin/packagesentinel npm install is-number
```

These commands run the PackageSentinel sandbox gate; they are not native `pip install` or `npm install` commands and do not install the package into your Linux Mint project.

## 2. Start the analysis API safely

For a same-machine development test, bind only to loopback:

```bash
export PACKAGESENTINEL_API_TOKEN="replace-with-a-long-random-secret"
sudo --preserve-env=PACKAGESENTINEL_API_TOKEN .venv/bin/packagesentinel server --host 127.0.0.1 --port 8765
```

For a separate Windows client, use a private VPN or a TLS-terminating reverse proxy in front of the worker. Configure a long random bearer token and restrict network access to trusted clients. Do not expose the privileged worker's raw API port directly to the public internet.

The health endpoint is:

```bash
curl http://127.0.0.1:8765/health
```

Confirm that `docker_available` and `bpftrace_available` are `true` before interpreting a report as a complete runtime test. The report must also show `completed` eBPF status for both N and N-1.

## 3. Build the Windows desktop and CLI executables

On Windows 10/11, open PowerShell in the project folder:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[desktop,dev]"
```

Set the worker URL and token. Prefer a private VPN or HTTPS endpoint:

```powershell
$env:PACKAGESENTINEL_API_URL = "https://your-private-worker.example"
$env:PACKAGESENTINEL_API_TOKEN = "your-worker-token"
```

Build both Windows executables:

```powershell
.\windows\build_windows.ps1
```

Outputs:

- `dist\PackageSentinel.exe` - graphical client.
- `dist\packagesentinel.exe` - command-line client.

The build script must run on Windows to produce genuine Windows executables. This source archive does not contain a prebuilt `.exe`.

## 4. Run pip-like and npm-like sandbox install commands

On Linux Mint, after installing PackageSentinel in its virtual environment and starting the local/remote analysis worker, use:

```bash
packagesentinel health
packagesentinel pip install pynum
packagesentinel npm install is-number
```

You can pin an exact version:

```bash
packagesentinel pip install requests==2.32.4
packagesentinel npm install express@4.18.3
packagesentinel npm install @scope/package@1.2.3
```

On Windows, use the same syntax with the executable name:

```powershell
.\dist\packagesentinel.exe pip install idna
.\dist\packagesentinel.exe npm install is-number
```

These are PackageSentinel subcommands, not native pip/npm. They send the package request to the worker, compare the candidate release with its predecessor, inspect both archives, and run installation attempts in separate disposable sandboxes. The package is **not** installed into the developer's project or onto the host, even if the heuristic verdict is `ALLOW`.

A `BLOCK` result exits with code 3, `REVIEW` exits with code 4, and a low-risk `ALLOW` exits with code 5 because host installation is deliberately not implemented in this prototype. Any request or analysis failure exits with code 2. The CLI prints this host-installation limitation before returning.

The PDF and JSON evidence are saved in the CLI's `reports` output folder. The desktop GUI saves them under `Documents\PackageSentinel Reports`.

## 5. How to validate the eBPF evidence

For a completed test, inspect the PDF's **Runtime and eBPF evidence** section and the JSON's `sandbox_runs` fields. Confirm:

- Previous and candidate sandbox status are `completed`.
- Previous and candidate eBPF status are `completed`.
- The candidate has process/file/network syscall events, where generated by the installation.
- Any new event is explained as an observed system-call attempt, not automatically as proof of successful access or data exfiltration.

The included bpftrace program observes `execve`, `openat`, `connect` and `unlinkat` syscall tracepoints on the dedicated Linux worker. It records event metadata only. A `connect` event does not prove a successful connection; the sandbox network is disabled. An `openat` event does not prove a successful read. Some runtime events do not map to a specific source-code line; those are reported as runtime evidence rather than fabricated line-level findings.

If `bpftrace` is missing, unsupported by the kernel, cannot attach, or cannot complete, the report must show missing eBPF evidence and the verdict cannot become `ALLOW`.

## 6. Understanding the PDF findings

Each static finding includes:

- Rule ID and severity (Critical / High / Medium / Low).
- Confidence indicator (heuristic, not a probability).
- Archive path and exact source line, where the source is line-addressable.
- A short code excerpt.
- What the code pattern may do and its possible impact.
- Whether the finding appears newly introduced in candidate release N.

Rules are indicators, not proof of malware. For example, `subprocess`, `child_process`, environment access and network APIs can be normal package functionality. Verify context and data flow before calling a line malicious.

A synthetic sample report is supplied at `reports/PackageSentinel_Illustrative_Report.pdf`. It demonstrates report layout only; its example code was inspected but never executed and it is not a verdict about a real package.

## 7. Current prototype boundaries

- Full recursive dependency resolution and lockfile coverage are not implemented. If a package declares dependencies, the completeness gate remains false and a benign verdict cannot become `ALLOW`.
- The sandbox disables network access. Packages requiring remote build dependencies can fail and receive `REVIEW`.
- Docker and eBPF were not available in the build environment used to produce this archive. The source and worker setup are included, but live eBPF operation must be verified on your own supported Linux worker.
- Windows PATH shims are experimental and bypassable. They do not intercept every `pip`, `npm`, `python -m pip`, `npm ci`, workspace, pnpm, yarn, or absolute-path invocation.
- There is no complete approved-artifact installer. This prototype never installs the scanned package on the developer's PC.
- The Random Forest module is only a baseline scaffold. No trained model or validated accuracy claim is included.
- This is not a production multi-tenant cloud service. A production deployment requires stronger per-job VM isolation, resource quotas, tenant separation, TLS, authentication lifecycle, rate limiting, audit/retention policy and full dependency/artifact enforcement.
