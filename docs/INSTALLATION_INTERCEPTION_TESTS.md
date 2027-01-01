# Installation interception tests
tests/test_install_gate.py (mocked analyzer + executor, no real installs):
parse per tool, multi-package, extras, scoped npm, unsupported matrix
(-r/-e/URL/git/custom index/global/no-args/local tarball), BLOCK/REVIEW/
INCOMPLETE prevent execution, ALLOW executes original argv with recursion
guard, REVIEW override env, backend failure fail-closed (exit 2),
unsupported exit 65, recursion passthrough, any-BLOCK blocks all,
protection_status shape. Real package-manager execution and sandbox
telemetry: NOT TESTED here (no Docker/eBPF on this VM).
