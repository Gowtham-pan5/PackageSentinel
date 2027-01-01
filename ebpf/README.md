# PackageSentinel eBPF telemetry

Install-time behaviour tracing for the sandbox worker: process execution,
outbound connect attempts (with destination IP:port), sensitive-path
opens, and file deletions — **only** for processes inside a tracked
sandbox-job cgroup. Events are metadata only (no file contents, no
payloads). A connect/open event records an *attempt*; in the
network-disabled sandbox it does not prove transmission or a successful
read.

> Run this only on the dedicated, disposable Linux analysis worker.
> Never load it on a developer/personal host, and never point it at
> cgroups that contain user data.

## Pieces

| File | Role |
|---|---|
| `sentinel_probe.bpf.c` | Kernel probe: `sched_process_exec`, `sys_enter_connect` (IPv4/IPv6/Unix sockaddr parsing), `sys_enter_openat` (in-kernel sensitive-path filter: `.ssh/`, `.aws/`, `.npmrc`, `.pypirc`, `id_rsa`, `.netrc`, `credentials`, `.docker/config`, `.kube/config`, `.gnupg/`), `sys_enter_unlinkat`. All gated by the `tracked_cgroups` map via `bpf_get_current_cgroup_id()`. Ring-buffer output plus a per-CPU `dropped_events` counter. Each event carries task `start_time` so PID reuse cannot corrupt lineage. |
| `../packagesentinel/telemetry/loader.py` | Userspace: capability check, `vmlinux.h` generation, clang compile, libbpf load/attach/map-populate/ring-buffer poll (ctypes), and a bpftrace fallback with the same cgroup filter. Raises `EbpfUnavailable` with concrete reasons instead of faking tracing. |
| `../packagesentinel/telemetry/ebpf_correlator.py` | Attributes events to jobs by cgroup id, builds `(pid, start_time_ns)` lineage/ancestry, bounds stored events per job with a dropped count, thread-safe. |
| `Makefile` | Worker build: `vmlinux.h`, `sentinel_probe.bpf.o`, optional skeleton, `check-deps`. |

## Worker setup (Ubuntu 22.04/24.04)

```bash
sudo apt update
sudo apt install -y clang llvm libbpf-dev bpftool linux-tools-common \
    linux-tools-$(uname -r) bpftrace
make -C ebpf check-deps
make -C ebpf            # generates vmlinux.h from kernel BTF, compiles probe
python -m packagesentinel.telemetry.loader   # capability report (JSON)
```

Requirements:

- Kernel with BTF (`/sys/kernel/btf/vmlinux`, `CONFIG_DEBUG_INFO_BTF=y`)
  and cgroup v2 (`/sys/fs/cgroup`).
- Loading/attaching: root, or `CAP_BPF` + `CAP_PERFMON`
  (`CAP_SYS_ADMIN` on pre-5.8 kernels). Building needs no privileges.
- The sandbox job must run in its own cgroup, e.g. a systemd slice/scope
  such as `packagesentinel.slice/ps-job-<id>.scope` (the offline sandbox
  runner already uses `--slice=packagesentinel.slice`). The cgroup id the
  kernel reports is the inode of that cgroup directory:
  `JobEventCorrelator.get_cgroup_id(path)`.

## Integration sketch

```python
from pathlib import Path
from packagesentinel.telemetry.ebpf_correlator import JobEventCorrelator
from packagesentinel.telemetry.loader import LibbpfLoader, check_capabilities

report = check_capabilities()
report.require("libbpf")            # raises EbpfUnavailable with reasons

correlator = JobEventCorrelator()
loader = LibbpfLoader(correlator, Path("ebpf/sentinel_probe.bpf.o"))
loader.load()
cgid = correlator.register_job(job_id, package_name, job_cgroup_path)
loader.track_cgroup(cgid)           # kernel starts recording this job only
try:
    ... run sandboxed install ...
    events = loader.poll(timeout_ms=500)
finally:
    loader.untrack_cgroup(cgid)
    correlator.unregister_job(cgid) # events remain readable for the report
    loader.close()
```

If libbpf is unavailable but bpftrace is present, `BpftraceRunner`
generates an equivalent cgroup-filtered program and feeds the same
correlator. If neither backend is available, the scan must be reported
as missing runtime evidence (REVIEW/INCOMPLETE) — never as clean.

## Honest limitations

- `connect` destination is read from the user sockaddr at syscall entry;
  a racing process could mutate it after entry (TOCTOU). Treat the
  destination as strong evidence, not proof.
- `openat` paths are the raw user string (relative paths are not resolved
  against `dfd`/cwd), truncated to 128 bytes; the sensitive filter is a
  substring match, so unusual spellings can evade it and innocent paths
  containing e.g. `credentials` will match.
- Ring-buffer drops are counted (`dropped_events` map) but lost events
  are lost; a non-zero drop count should mark runtime evidence incomplete.
- The probe observes install-time behaviour only. Import-time or delayed
  payloads (the durabletask compromise activated on import) need the
  sandbox to also import/exercise the package, which is a policy decision
  for the worker, not something this probe decides.
