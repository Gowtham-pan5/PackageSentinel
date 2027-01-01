# PackageSentinel architecture

PackageSentinel is a pre-install gate for npm and PyPI dependency updates.
It is built around three core ideas, which every component serves:

1. **Version-aware N vs N−1 comparison** — a candidate release is judged by
   what changed relative to its previous stable predecessor, not in isolation.
   Findings that already existed in N−1 are down-weighted; newly introduced
   behaviour is what matters.
2. **Sandboxed install-time behaviour, for both npm and PyPI** — both releases
   are installed only inside disposable, network-disabled Linux sandboxes and
   their runtime behaviour (process execution, file access, network attempts,
   deletions) is observed and diffed.
3. **Explainable verdicts** — every result is ALLOW, REVIEW, BLOCK or
   INCOMPLETE with file/line-level evidence attached. Missing evidence fails
   closed to REVIEW/INCOMPLETE, never ALLOW.

## Workflow: registry to report

```text
package spec (ecosystem, name, version?)
  |
  v
[1] Advisory check (analysis/advisory.py)
    OSV query before any download. Known-malicious release -> BLOCK with
    advisory evidence, artifact never downloaded. Check failure -> REVIEW.
  |
  v
[2] Registry collection + version pairing
    registry/pypi.py, registry/npm.py, registry_collector.py,
    version_pairer.py
    Resolve candidate N and previous stable predecessor N-1 (dev/pre-releases
    skipped), prefer the artifact users actually install (wheel before sdist),
    verify registry hash/integrity, retry with backoff.
  |
  v
[3] Transitive dependency resolution
    analyzer/dependency_resolver.py, analyzer/npm_semver.py
    Full PyPI (PEP 508, markers, extras, requires_python) and npm
    (node-semver ranges, optional/peer handling) graphs. Conflicts and
    unavailable pins are reported INCOMPLETE, never silently substituted.
  |
  v
[4] Static analysis + release diff
    analysis/archive.py, analysis/static_analyzer.py, analysis/diff.py
    Bounded in-memory archive inspection, line-level rules (lifecycle hooks,
    credential paths, URLs/IPs, obfuscation, exec/eval), introduced vs
    persistent finding classification.
  |
  v
[5] Sandboxed install + runtime telemetry
    sandbox/runner.py (Docker), sandbox/offline_runner.py (bubblewrap),
    sandbox/wheelhouse.py (offline artifacts), sandbox/bpftrace.bt,
    telemetry/loader.py + telemetry/ebpf_correlator.py, ebpf/sentinel_probe.bpf.c
    Disposable, network-disabled, non-root installs; cgroup-attributed
    exec/connect/openat/unlinkat events diffed between N-1 and N.
  |
  v
[6] ML advisory evidence
    ml/features.py, ml/detector.py, ml/dataset.py, ml/dysec_import.py
    Calibrated Random Forest probability. Advisory only: it can escalate
    ALLOW -> REVIEW, never BLOCK or ALLOW by itself.
  |
  v
[7] Risk engine + verdict (analysis/risk.py, analysis/engine.py)
    Introduced findings full weight, persistent at 10%, per-rule caps,
    completeness gate. ALLOW only with complete evidence and low risk.
  |
  v
[8] Evidence store + reports
    storage/db.py (SQLite), reporting/pdf_report.py
    JSON evidence record + line-level PDF report.
```

## Entry points

| Component | File | Role |
|---|---|---|
| Worker API | `packagesentinel/api.py` | FastAPI service on the dedicated Linux worker; synchronous analyze + report retrieval (see API.md) |
| Production gateway | `packagesentinel/production_gateway.py` | Tenant API keys, roles, rate limiting, hash-chained audit log, async scan jobs |
| CLI | `packagesentinel/cli.py` | Command-line client and install gate |
| Desktop | `packagesentinel/desktop.py`, `packagesentinel/ui/` | PySide6 client (summary, dependency inventory, findings, history) |
| Client library | `packagesentinel/client.py` | HTTP client used by CLI/desktop |
| Config | `packagesentinel/config.py` | Environment-driven settings |
| Models | `packagesentinel/models.py` | Request/finding/verdict schemas |

## Safety boundaries

- Untrusted package code executes **only** in a disposable sandbox on a
  dedicated Linux worker — never on the API host's filesystem, never on the
  developer's machine, and not at all for advisory-BLOCKed releases.
- Known-compromised versions are never installed, imported or executed;
  advisory/static checks only.
- The gateway honestly reports its isolation level (`sandbox-fallback`,
  `vm_created=false`) until real Firecracker microVM dispatch exists.
- See `docs/SECURITY_MODEL.md` for the threat model and
  `docs/LIMITATIONS.md` for what is not yet verified or implemented.
