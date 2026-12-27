# Implementation status - 0.1.0

## Implemented in source

- [x] npm registry metadata + N / N-1 selection
- [x] PyPI JSON metadata + N / N-1 selection
- [x] artifact download size cap and hash/integrity verification
- [x] safe in-memory archive inspection with traversal checks
- [x] static source indicators with line numbers and snippets
- [x] npm lifecycle metadata findings
- [x] direct dependency declaration comparison
- [x] Docker sandbox launcher with network disabled and resource/security restrictions
- [x] Linux bpftrace syscall program and host-side runner
- [x] runtime event normalization and candidate-vs-previous comparison
- [x] heuristic fail-closed decision engine
- [x] FastAPI worker API, CLI client and PySide6 desktop client source
- [x] SQLite evidence persistence
- [x] line-level PDF and JSON reports
- [x] optional Random Forest baseline scaffold
- [x] test suite for major pure-code components
- [x] Windows EXE build and experimental PATH shim scripts

## Not complete / requires further implementation

- [ ] complete npm lockfile resolution and all transitive dependency artifact retrieval
- [ ] complete PyPI resolver for markers, extras, wheels/sdists and all transitive dependencies
- [ ] package-manager registry proxy that enforces every package fetch, not only limited PATH shims
- [ ] immutable artifact staging and approved-artifact installation into the developer's project
- [ ] multi-tenant cloud control plane, queue, job scheduler, per-job disposable VM provisioning and teardown
- [ ] robust eBPF destination/process correlation and broader behavioural event schema
- [ ] trained Random Forest with validated package-disjoint, time-aware dataset
- [ ] calibrated thresholds, false-positive analysis and research metrics
- [ ] production authentication, TLS termination, audit/retention policy and rate limiting
- [ ] Windows executable built and tested on a Windows machine

Do not describe unchecked items as implemented or validated.
