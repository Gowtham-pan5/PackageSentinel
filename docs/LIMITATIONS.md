# Research limitations

PackageSentinel is a research prototype. This page lists what it does **not**
do or has **not** verified, so results are never overstated. See
`docs/IMPLEMENTATION_STATUS.md` for the implemented/verified checklist.

## Detection scope

- **Install-time only.** Behaviour is observed during installation in the
  sandbox. Delayed, conditional or import-time payloads (time bombs,
  environment checks, payloads triggered only by specific inputs) can evade
  detection. A clean install trace is not proof a package is safe.
- **Heuristic risk score.** The score is a capped, explainable triage score,
  not a calibrated probability of malice. Static rules can false-positive on
  legitimate installers (native builds, code generation, credential handling
  in auth libraries) and false-negative on novel obfuscation.
- **First releases.** With no predecessor, every finding counts as
  "introduced"; large legitimate first releases can score REVIEW/high.
  Per-rule caps prevent a single rule from BLOCKing alone.
- **Non-runtime directories** (tests, examples, docs, fixtures, third_party)
  are excluded from static scoring by design and only counted in stats.

## Dependency analysis

- The transitive graph is resolved and inventoried, and completeness gates
  the verdict — but **transitive nodes are not yet individually
  static/sandbox scanned**. A malicious transitive dependency is visible in
  the inventory, not yet independently verdicted.
- The resolver is greedy latest-satisfying with conflict reporting, not a
  backtracking solver. npm lockfile/nested-placement modelling, npm `engines`
  enforcement, and git/URL/workspace ranges are not supported (reported
  INCOMPLETE). PyPI platform/wheel-tag availability is only partially checked
  beyond `requires_python`.

## Machine learning

- The bundled model is a **demo trained on synthetic fixtures only**
  (`models/model_card.json`). Its metrics are plumbing checks, **not**
  real-world detection accuracy. F1 ≥ 0.90 / FPR ≤ 5% remain unmeasured
  targets until a labelled malicious + benign dataset is built and evaluated
  with package-disjoint, time-aware splits.
- ML output is advisory evidence only: it can escalate ALLOW → REVIEW, never
  BLOCK or ALLOW by itself. Missing features are imputed from training
  medians, never treated as suspicious zeros.
- DySec integration is label-only import with provenance
  (`docs/DYSEC_DATASET_INTEGRATION.md`); labels are not behavioural features.

## Sandbox and telemetry

- **eBPF load is unverified.** The probe source, libbpf loader, bpftrace
  fallback and correlator are built and unit-tested, and the probe
  syntax-compiles against stub headers — but verifier acceptance, CO-RE
  relocation, load/attach and ring-buffer delivery still need a dedicated
  Linux worker with bpftool/libbpf-dev/bpftrace and kernel BTF
  (`ebpf/README.md`).
- Bubblewrap isolation shares the host kernel and has no seccomp profile yet;
  it is namespace isolation, not VM isolation. Firecracker microVM dispatch
  is not implemented; the gateway reports `sandbox-fallback` /
  `vm_created=false` honestly.
- Runtime telemetry records metadata (exec paths, connect destinations,
  sensitive-path opens, unlinks), not file contents or network payloads.
  Openat paths are raw/truncated and the in-kernel sensitive-path filter is
  substring-based: evadable, and can false-match innocent paths. Ring-buffer
  drops are counted; nonzero drops mean runtime evidence is incomplete.
- The Docker sandbox path needs Docker on the worker and is not exercised by
  CI or on the development VM.

## Platform and enforcement

- **Windows shims are bypassable.** The experimental pip/npm PATH shims do
  not gate every route (`npm ci`, `npm update`, `npm rebuild`,
  `python -m pip`, direct interpreter paths). They are a convenience gate,
  not enforcement. The Windows EXE build/test still needs a Windows machine.
- There is no registry proxy or approved-artifact installer: an ALLOW verdict
  does not install anything, and nothing stops a developer installing a
  package outside PackageSentinel.
- The gateway is single-host (in-process job threads, local audit log):
  no distributed queue, rate limiting or audit, and TLS termination is the
  operator's responsibility.

## Evaluation status

- No labelled real-world evaluation has been run. Clean-package scans and the
  compromised-`durabletask` advisory BLOCK demonstrate the pipeline and
  fail-closed behaviour; they are not detection-accuracy results.
- Known-compromised package versions are never installed, imported or
  executed for evaluation — advisory/static checks only.

## v0.3.1 notes

- Dependency coverage is explicit in every report (`dependency_coverage`):
  transitive dependencies are resolved and inventoried but not individually
  scanned (`inventory_only`, `analyzed_nodes=0`), so ALLOW is effectively
  limited to dependency-free packages until per-node scanning exists.
- URL validation is allowlist + literal-IP based with per-redirect
  revalidation; DNS rebinding of an allowlisted hostname (resolve-and-pin)
  is not implemented and remains a residual risk.
- Wheelhouse downloads delegate TLS/redirect handling to pip/npm, mitigated
  by registry pinning, strict spec validation and hash verification.
- Python AST detection is call-name based (no data-flow); getattr
  indirection and aliased builtins can evade it.

## v0.3.2 notes

- DNS pinning covers the requests paths in registry/common.py (metadata +
  artifact download): resolve, validate every address, connect to the
  validated IP with SNI/hostname verification. The httpx resolver, the
  advisory session and pip/npm subprocess downloads are NOT pinned and
  retain a DNS-rebinding TOCTOU gap.
- Transitive dependencies now get per-node advisory + static analysis
  (bounded, default 50 nodes, sequential, static only - no per-dependency
  sandbox). Large trees report partially_analyzed.
- Every report carries verdict_basis distinguishing advisory-confirmed
  BLOCK from fail-closed incomplete evidence.
