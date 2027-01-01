# Linux monitoring architecture
Pipeline: shim -> packagesentinel.gate parse -> AnalysisEngine
(advisory check, N vs N-1 static diff, dependency scan, sandbox install
where Docker/bubblewrap available, eBPF telemetry where tooling present)
-> verdict -> gate executes or blocks the real package manager.
Recursion guard PACKAGESENTINEL_GATE_ACTIVE prevents self-interception.
Missing sandbox/eBPF => incomplete evidence => REVIEW, never ALLOW.
Docker/eBPF/Firecracker remain unverified on this VM (see
VALIDATION_REPORT_v0.3.2.md); gate logic itself is unit-tested with
mocked analyzer/executor. No kernel module, no root required.
