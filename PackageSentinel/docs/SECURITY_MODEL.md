# PackageSentinel prototype security model

## Trust boundaries

1. **Windows client:** trusted UI and API client, but not the execution boundary for untrusted packages.
2. **Worker API:** privileged orchestration service on a dedicated Linux VM. Keep it private and authenticated.
3. **Registry artifacts:** untrusted bytes. Verify registry-provided hashes/integrity and impose size/time limits.
4. **Sandbox container:** untrusted package installation runs with no network, no extra capabilities, non-root UID, read-only rootfs, bounded tmpfs, memory/CPU/PID limits.
5. **eBPF monitor:** runs on the worker host while a single job is active. Do not grant BPF capabilities to the untrusted container.
6. **Evidence store and reports:** store structured evidence, exact paths/lines and telemetry completeness. Do not treat missing events as benign.

## Sandbox execution rules

- Do not run the sandbox worker on a developer's everyday PC.
- Use a disposable Linux VM for each untrusted job in a multi-user service.
- Keep the Docker daemon and worker control plane outside the untrusted container.
- Never mount the Docker socket into the package container.
- Do not use `--privileged`, host PID namespace, host network, host filesystem mounts, or host devices.
- Default to network-disabled execution. Any future monitored egress mode must use a controlled proxy, DNS logging and strict destination policy, not unrestricted Internet access.
- Destroy the job VM/container and temporary artifacts after evidence is persisted.
- If an install step fails due to missing offline dependencies, report the run as incomplete.

## Important eBPF note

The included `bpftrace.bt` observes Linux syscall tracepoints for `execve`, `openat`, `connect`, and `unlinkat`. Kernel tracepoint names and argument layouts may vary. Validate the script on the exact worker kernel with `bpftrace -lv` and a harmless test process before handling untrusted packages. The code does not collect file content or packet payloads.

## Fail-closed policy

`REVIEW` is mandatory if any of the following is missing: verified candidate artifact, verified predecessor, successful candidate sandbox run, successful predecessor sandbox run, completed eBPF traces for both releases, or complete dependency tree. The current dependency resolver only checks direct package metadata, so packages declaring dependencies are not eligible for `ALLOW` yet.

## Not a security certification

This is a research prototype and is not yet suitable as a public security service. Docker containers share a host kernel; stronger multi-tenant containment requires dedicated disposable VMs, isolation testing, resource quotas, a hardened control plane, secrets management, patching, and monitoring.
