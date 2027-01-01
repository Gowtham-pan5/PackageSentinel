# Implementation status - 0.3.1 (1 January 2027)

## Implemented and tested

- [x] npm + PyPI registry metadata, candidate / previous-stable-predecessor pairing
- [x] OSV advisory check before download: known-malicious release => BLOCK with
      advisory evidence, artifact never downloaded (seed fallback for
      durabletask 1.4.1-1.4.3 when OSV is unreachable; check failure => REVIEW)
- [x] Artifact choice prefers the wheel users install (none-any, then platform
      wheel, sdist last); hash/integrity verification; registry retry/backoff
- [x] Bounded in-memory archive inspection; versioned sdist top dir stripped so
      N vs N-1 finding diffs match; skipped binary/oversized files counted
- [x] Static rules with line evidence; credential rule matches real secret
      paths only; test/third_party/examples excluded from scoring
- [x] Version-aware risk: introduced findings full weight, persistent at 10%,
      per-rule caps, score breakdown; fail-closed ALLOW gating
- [x] Transitive dependency resolution, PyPI (markers, extras, requires_python,
      conflict reporting, caching) and npm (node-semver ranges incl. spaced
      comparators, optional/peer handling); wired into report inventory and
      `dependency_tree_complete`. Unavailable pins are INCOMPLETE, never
      substituted with another version
- [x] Offline wheelhouse builder (PyPI wheels + build backends, npm tarballs
      with SRI verification)
- [x] Hardened offline sandbox runner: disposable target, bubblewrap namespaces
      (no network/home, read-only system, capability drop, resource limits),
      systemd cgroup scope, fail-closed when no isolation is available;
      install success alone is never CLEAN
- [x] eBPF probe source: exec/connect/openat/unlinkat, cgroup-gated, PID-reuse
      safe identity, ring buffer + dropped counter; libbpf loader and bpftrace
      fallback with honest capability checks; correlator with bounded storage
- [x] ML feature extraction from archive/findings/runtime events; calibrated
      Random Forest with median imputation (missing != suspicious zero);
      package-disjoint, time-aware dataset tooling. Bundled model is a DEMO
      trained on synthetic fixtures only (see models/model_card.json); its
      probability is advisory evidence and can only escalate ALLOW -> REVIEW
- [x] Production gateway: tenant API keys (hashed, env-configured), roles,
      rate limiting, hash-chained fsynced audit log, real job execution with
      tenant-isolated status/list endpoints, honest isolation reporting
      (sandbox-fallback, vm_created=false when Firecracker/KVM absent)
- [x] FastAPI worker API, CLI, PySide6 desktop source, SQLite evidence store,
      PDF/JSON reports, demo gate
- [x] DySec label-only dataset import merged in (`ml/dysec_import.py`,
      `scripts/import_dysec_labels.py`; labels carry provenance and are never
      treated as behavioural features; no pickle/joblib loading)
- [x] MIT LICENSE file; GitHub Actions CI (Python 3.11/3.12, ruff, pytest,
      non-blocking mypy) in `.github/workflows/ci.yml` — CI itself runs on
      GitHub after push; Docker/eBPF/Windows paths are not covered by CI
- [x] Architecture, API and limitations docs (`docs/ARCHITECTURE.md`,
      `docs/API.md`, `docs/LIMITATIONS.md`)
- [x] 121 automated tests passing (1 Jan 2027, includes DySec import tests)

## Built but not verifiable on the development VM

- [ ] eBPF compile against kernel BTF, verifier acceptance, libbpf load/attach
      and ring-buffer delivery (needs bpftool, libbpf-dev, bpftrace on a
      dedicated Linux worker; see ebpf/README.md)
- [ ] Firecracker microVM dispatch (needs /dev/kvm); gateway reports
      sandbox-fallback until then
- [ ] Windows EXE build/test (needs a Windows machine)
- [ ] Docker sandbox path (needs Docker on the worker)

## Still requires real-world inputs / future work

- [ ] Labelled malicious + benign dataset for real ML metrics (F1/FPR targets
      are unmeasured; synthetic-fixture metrics are plumbing checks only)
- [ ] Per-transitive-dependency static/sandbox scanning (graph is resolved and
      inventoried; each node is not yet individually scanned)
- [ ] Backtracking dependency solver (current resolver is greedy with conflict
      reporting), npm lockfile/nested placement modelling
- [ ] Registry proxy / approved-artifact installer enforcement
- [ ] Multi-host queue, TLS termination, distributed rate limiting/audit

Do not describe unchecked items as implemented or validated.
