"""Offline, isolated install runner.

Isolation strategy, strongest first:

1. ``bubblewrap+systemd`` / ``bubblewrap`` — user/IPC/PID/net/UTS
   namespaces, no home directory, read-only system, disposable tmpfs
   ``/tmp``, the job directory is the only writable bind, environment
   cleared, artifact and wheelhouse read-only. A systemd scope adds
   cgroup attribution and memory/CPU/task limits when available.
2. ``systemd+netns`` — systemd scope (cgroup + limits) with a network
   namespace only. The filesystem is shared, so this is materially
   weaker and is reported as such in ``isolation_level``.
3. Nothing usable — the install is *not* run and the verdict is
   INCOMPLETE. We never fall back to running untrusted install code
   unisolated, and install success alone is never a CLEAN verdict;
   :func:`finalize_verdict` requires a model score for CLEAN.

Installs go into a disposable per-job target directory which is deleted
afterwards unless ``keep_target`` is set. The shared venv is never
mutated.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Optional, Sequence


class ScanVerdict(str, Enum):
    MALICIOUS = "malicious"
    SUSPICIOUS = "suspicious"
    CLEAN = "clean"
    INCOMPLETE = "incomplete"  # Must never be treated as CLEAN


class FailureReason(str, Enum):
    NONE = "none"
    MISSING_BUILD_DEPENDENCY = "missing_build_dependency"
    OFFLINE_WHEEL_UNAVAILABLE = "offline_wheel_unavailable"
    SANDBOX_TIMEOUT = "sandbox_timeout"
    INSTALL_RUNTIME_ERROR = "install_runtime_error"
    ISOLATION_UNAVAILABLE = "isolation_unavailable"


@dataclass
class SandboxExecutionResult:
    package: str
    job_id: str
    cgroup_path: str
    install_succeeded: bool
    verdict: ScanVerdict
    failure_reason: FailureReason = FailureReason.NONE
    missing_requirements: List[str] = field(default_factory=list)
    stdout: str = ""
    stderr: str = ""
    isolation_level: str = "none"
    install_target: str = ""
    target_cleaned: bool = False
    ecosystem: str = "pypi"
    exit_code: Optional[int] = None
    duration_seconds: float = 0.0
    filesystem_activity: dict = field(default_factory=dict)
    observed_telemetry: List[str] = field(default_factory=list)
    unavailable_telemetry: List[str] = field(default_factory=list)
    evidence_completeness: dict = field(default_factory=dict)


BUILD_ERROR_SIGNATURES = (
    "Could not find a version that satisfies the requirement",
    "No matching distribution found for",
    "BackendUnavailable",
    "Cannot import 'setuptools.build_meta'",
    "error: command 'gcc' failed",
    "Failed building wheel for",
)


class OfflineSandboxRunner:
    def __init__(
        self,
        wheelhouse_dir: Path,
        timeout_sec: int = 120,
        memory_limit_mb: int = 1024,
        cpu_quota_percent: int = 100,
        max_tasks: int = 256,
        prefer_bwrap: bool = True,
        keep_target: bool = False,
    ) -> None:
        self.wheelhouse_dir = Path(wheelhouse_dir)
        self.timeout_sec = timeout_sec
        self.memory_limit_mb = memory_limit_mb
        self.cpu_quota_percent = cpu_quota_percent
        self.max_tasks = max_tasks
        self.prefer_bwrap = prefer_bwrap
        self.keep_target = keep_target

    # -- failure classification -------------------------------------------

    def _classify_install_failure(self, stderr: str) -> tuple[FailureReason, List[str]]:
        missing: List[str] = []
        for line in stderr.splitlines():
            if "No matching distribution found for" in line:
                pkg = line.split("No matching distribution found for", 1)[-1].strip()
                missing.append(pkg)
        if missing:
            return FailureReason.OFFLINE_WHEEL_UNAVAILABLE, missing
        if any(sig in stderr for sig in BUILD_ERROR_SIGNATURES):
            return FailureReason.MISSING_BUILD_DEPENDENCY, missing
        return FailureReason.INSTALL_RUNTIME_ERROR, missing

    # -- command construction ---------------------------------------------

    def _install_command(
        self,
        ecosystem: str,
        artifact_name: str,
        *,
        in_bwrap: bool,
        venv_python: Path,
        job_dir: Path,
        npm_tarballs: Sequence[str] = (),
    ) -> List[str]:
        """The install command itself, with paths for its environment."""
        if ecosystem == "npm":
            prefix = "/work/npm-installed" if in_bwrap else str(job_dir / "npm-installed")
            artifact = f"/input/{artifact_name}" if in_bwrap else str(job_dir / "input" / artifact_name)
            extra = (
                [f"/wheelhouse/npm/{name}" for name in npm_tarballs]
                if in_bwrap
                else [str(self.wheelhouse_dir / "npm" / name) for name in npm_tarballs]
            )
            # Dependencies from the wheelhouse are passed as tarball
            # arguments so npm can satisfy them fully offline. Lifecycle
            # scripts run (that is the behaviour under test) and their
            # output is captured via --foreground-scripts.
            return [
                "npm", "install",
                "--prefix", prefix,
                "--offline", "--no-audit", "--no-fund",
                "--foreground-scripts", "--ignore-scripts=false",
                artifact, *extra,
            ]
        venv_is_usr = False
        try:
            vp = Path(venv_python).expanduser()
            if not vp.is_absolute():
                vp = Path.cwd() / vp
            venv_is_usr = vp.parent.parent.resolve() == Path("/usr").resolve()
        except OSError:
            venv_is_usr = False
        python = ("/usr/bin/python3" if venv_is_usr else "/opt/venv/bin/python") if in_bwrap else str(venv_python)
        target = "/work/target" if in_bwrap else str(job_dir / "target")
        wheelhouse = "/wheelhouse" if in_bwrap else str(self.wheelhouse_dir)
        artifact = f"/input/{artifact_name}" if in_bwrap else str(job_dir / "input" / artifact_name)
        return [
            python, "-m", "pip", "install",
            "--no-index",
            f"--find-links={wheelhouse}",
            "--no-build-isolation",
            "--no-input", "--no-cache-dir",
            "--disable-pip-version-check",
            "--target", target,
            artifact,
        ]

    def _bwrap_command(
        self,
        inner: List[str],
        *,
        job_dir: Path,
        artifact_path: Path,
        venv_python: Path,
        ecosystem: str,
    ) -> List[str]:
        # Do not resolve(): venv python is a symlink to the system
        # interpreter, and resolving it would bind /usr over /opt/venv.
        venv_path = Path(venv_python).expanduser()
        if not venv_path.is_absolute():
            venv_path = Path.cwd() / venv_path
        venv_dir = venv_path.parent.parent
        cmd = [
            "bwrap",
            "--unshare-user-try", "--unshare-ipc", "--unshare-pid",
            "--unshare-net", "--unshare-uts",
            "--die-with-parent", "--new-session",
            "--cap-drop", "ALL",
            "--clearenv",
            "--setenv", "PATH", "/opt/shim:/opt/venv/bin:/usr/bin:/bin",
            "--setenv", "HOME", "/tmp",
            "--setenv", "TMPDIR", "/tmp",
            "--setenv", "npm_config_cache", "/tmp/npm-cache",
            "--setenv", "PIP_NO_INDEX", "1",
            "--setenv", "PYTHONDONTWRITEBYTECODE", "1",
            "--ro-bind", "/usr", "/usr",
        ]
        for system_dir in ("/lib", "/lib64", "/etc/ssl"):
            if Path(system_dir).exists():
                cmd += ["--ro-bind", system_dir, system_dir]
        cmd += [
            "--symlink", "usr/bin", "/bin",
            "--symlink", "usr/sbin", "/sbin",
            "--proc", "/proc",
            "--dev", "/dev",
            "--tmpfs", "/tmp",
            "--bind", str(job_dir), "/work",
            "--dir", "/input",
            "--ro-bind", str(artifact_path), f"/input/{artifact_path.name}",
            "--dir", "/opt",
        ]
        # Avoid re-binding /usr over /opt/venv when given a system interpreter.
        if venv_dir.resolve() != Path("/usr").resolve():
            cmd += ["--ro-bind", str(venv_dir), "/opt/venv"]
        if self.wheelhouse_dir.exists():
            cmd += ["--ro-bind", str(self.wheelhouse_dir), "/wheelhouse"]
        else:
            cmd += ["--dir", "/wheelhouse"]
        if ecosystem == "npm":
            npm_cli = self._npm_cli_js()
            if npm_cli is not None:
                cmd += ["--ro-bind", str(npm_cli.parent.parent), "/opt/npm"]
            shim_dir = job_dir / "shim"
            if shim_dir.exists():
                cmd += ["--ro-bind", str(shim_dir), "/opt/shim"]
        # Resource limits inside the namespace. RLIMIT_AS is set
        # generously (interpreters reserve large virtual space); the
        # hard memory cap comes from the systemd scope when present.
        limited = inner
        if shutil.which("prlimit"):
            limited = [
                "prlimit",
                f"--cpu={self.timeout_sec}",
                f"--nproc={self.max_tasks}",
                "--nofile=512",
                "--fsize=536870912",
                "--",
                *inner,
            ]
        return cmd + limited

    @staticmethod
    def _npm_cli_js() -> Optional[Path]:
        npm = shutil.which("npm")
        if not npm:
            return None
        resolved = Path(npm).resolve()
        if resolved.name == "npm-cli.js":
            return resolved
        candidate = resolved.parent / "npm-cli.js"
        return candidate if candidate.exists() else None

    def _systemd_wrap(self, cmd: List[str], job_id: str) -> List[str]:
        return [
            "systemd-run", "--scope", "--quiet",
            f"--unit=ps-job-{job_id}",
            "--slice=packagesentinel.slice",
            "-p", f"MemoryMax={self.memory_limit_mb}M",
            "-p", f"CPUQuota={self.cpu_quota_percent}%",
            "-p", f"TasksMax={self.max_tasks}",
            *cmd,
        ]

    # -- execution ---------------------------------------------------------

    def run_isolated_install(
        self,
        package_wheel_or_sdist: Path,
        job_id: str,
        cgroup_name: str,
        venv_python: Path,
        ecosystem: str = "pypi",
    ) -> SandboxExecutionResult:
        artifact_path = Path(package_wheel_or_sdist)
        cgroup_path = f"/sys/fs/cgroup/packagesentinel.slice/{cgroup_name}"
        try:
            Path(cgroup_path).mkdir(parents=True, exist_ok=True)
        except OSError:
            # eBPF attribution needs the cgroup, but the install can
            # still run isolated; isolation_level reports what was used.
            cgroup_path = ""

        job_dir = Path(tempfile.mkdtemp(prefix=f"ps-job-{job_id}-"))
        target = job_dir / ("npm-installed" if ecosystem == "npm" else "target")
        result = SandboxExecutionResult(
            package=artifact_path.name,
            job_id=job_id,
            cgroup_path=cgroup_path,
            install_succeeded=False,
            verdict=ScanVerdict.INCOMPLETE,
            install_target=str(target),
            ecosystem=ecosystem,
        )
        try:
            if not artifact_path.is_file():
                result.failure_reason = FailureReason.INSTALL_RUNTIME_ERROR
                result.stderr = f"artifact not found: {artifact_path}"
                return result

            # Stage a read-only copy inside the job dir for the fallback
            # path; bwrap binds the original read-only.
            input_dir = job_dir / "input"
            input_dir.mkdir(parents=True, exist_ok=True)
            staged = input_dir / artifact_path.name
            shutil.copyfile(artifact_path, staged)
            staged.chmod(0o444)

            npm_tarballs: List[str] = []
            if ecosystem == "npm":
                self._prepare_npm_shim(job_dir)
                npm_dir = self.wheelhouse_dir / "npm"
                if npm_dir.exists():
                    npm_tarballs = sorted(
                        p.name for p in npm_dir.glob("*.tgz") if p.name != artifact_path.name
                    )

            attempts: List[tuple[str, List[str]]] = []
            if self.prefer_bwrap and shutil.which("bwrap"):
                inner = self._install_command(
                    ecosystem, artifact_path.name, in_bwrap=True,
                    venv_python=venv_python, job_dir=job_dir,
                    npm_tarballs=npm_tarballs,
                )
                bwrap_cmd = self._bwrap_command(
                    inner, job_dir=job_dir, artifact_path=artifact_path,
                    venv_python=venv_python, ecosystem=ecosystem,
                )
                if shutil.which("systemd-run"):
                    attempts.append(("bubblewrap+systemd", self._systemd_wrap(bwrap_cmd, job_id)))
                attempts.append(("bubblewrap", bwrap_cmd))
            if shutil.which("systemd-run") and shutil.which("unshare"):
                inner = self._install_command(
                    ecosystem, artifact_path.name, in_bwrap=False,
                    venv_python=venv_python, job_dir=job_dir,
                    npm_tarballs=npm_tarballs,
                )
                attempts.append((
                    "systemd+netns",
                    self._systemd_wrap(["unshare", "--net", *inner], job_id),
                ))

            if not attempts:
                result.failure_reason = FailureReason.ISOLATION_UNAVAILABLE
                result.stderr = "no isolation mechanism available (need bubblewrap or systemd-run+unshare); install not run"
                return result

            before_fs = _snapshot_dir(job_dir)
            for isolation_level, cmd in attempts:
                t0 = time.monotonic()
                outcome = self._run_once(cmd)
                elapsed = round(time.monotonic() - t0, 3)
                if outcome is None:
                    continue  # wrapper itself failed; try weaker isolation
                proc_stdout, proc_stderr, return_code, timed_out = outcome
                after_fs = _snapshot_dir(job_dir)
                fs_diff = _diff_snapshots(before_fs, after_fs)
                result.isolation_level = isolation_level
                result.stdout = proc_stdout
                result.stderr = proc_stderr
                result.exit_code = return_code
                result.duration_seconds = elapsed
                result.filesystem_activity = fs_diff
                result.observed_telemetry = [
                    "exit_code",
                    "stdout_stderr",
                    "duration_seconds",
                    "work_filesystem_diff",
                ]
                result.unavailable_telemetry = [
                    "ebpf_syscalls",
                    "process_exec_trace",
                    "outbound_connect_trace",
                ]
                result.evidence_completeness = {
                    "isolation_applied": isolation_level,
                    "network_isolated": isolation_level in ("bubblewrap+systemd", "bubblewrap", "systemd+netns"),
                    "filesystem_isolated": isolation_level in ("bubblewrap+systemd", "bubblewrap"),
                    "filesystem_diff_observed": True,
                    "ebpf_telemetry_observed": False,
                    "process_trace_observed": False,
                    "network_attempt_trace_observed": False,
                    "missing_telemetry_is_not_safety": True,
                }
                if timed_out:
                    result.failure_reason = FailureReason.SANDBOX_TIMEOUT
                    return result
                if return_code == 0:
                    result.install_succeeded = True
                    result.failure_reason = FailureReason.NONE
                    # Install success alone is not CLEAN; finalize_verdict
                    # requires a model score.
                    result.verdict = ScanVerdict.INCOMPLETE
                    return result
                reason, missing = self._classify_install_failure(proc_stderr + proc_stdout)
                result.failure_reason = reason
                result.missing_requirements = missing
                return result

            result.failure_reason = FailureReason.ISOLATION_UNAVAILABLE
            result.stderr = "all isolation wrappers failed to launch; install not run"
            return result
        finally:
            if self.keep_target:
                result.target_cleaned = False
            else:
                shutil.rmtree(job_dir, ignore_errors=True)
                result.target_cleaned = not job_dir.exists()

    def _prepare_npm_shim(self, job_dir: Path) -> None:
        shim_dir = job_dir / "shim"
        shim_dir.mkdir(parents=True, exist_ok=True)
        shim = shim_dir / "npm"
        shim.write_text("#!/bin/sh\nexec /usr/bin/node /opt/npm/bin/npm-cli.js \"$@\"\n")
        shim.chmod(0o555)

    def _run_once(self, cmd: List[str]):
        """Run one attempt. Returns None only if the wrapper failed to
        launch (so a weaker isolation may be tried); an install that
        actually ran and failed is returned, never retried weaker."""
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True,
                timeout=self.timeout_sec, check=False,
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "Sandbox execution timed out")
            return stdout, stderr, None, True
        except OSError:
            return None
        stderr = proc.stderr or ""
        if proc.returncode != 0 and (
            stderr.startswith("bwrap:")
            or "Failed to start transient scope" in stderr
            or "Failed to create control group" in stderr
            or "System has not been booted with systemd" in stderr
            or "Failed to connect to bus" in stderr
        ):
            return None
        return proc.stdout or "", stderr, proc.returncode, False


def finalize_verdict(
    sandbox_res: SandboxExecutionResult,
    dep_status: str,
    calibrated_malware_prob: Optional[float],
    threshold: float = 0.65,
) -> ScanVerdict:
    """Enforces invariant: failed/partial scans can escalate to MALICIOUS, never downgrade to CLEAN."""
    if calibrated_malware_prob is not None and calibrated_malware_prob >= threshold:
        return ScanVerdict.MALICIOUS
    if not sandbox_res.install_succeeded or dep_status != "complete":
        return ScanVerdict.INCOMPLETE
    if calibrated_malware_prob is None:
        # No model score means no evidence for CLEAN.
        return ScanVerdict.INCOMPLETE
    if calibrated_malware_prob >= (threshold * 0.6):
        return ScanVerdict.SUSPICIOUS
    return ScanVerdict.CLEAN


def _snapshot_dir(root: Path, max_entries: int = 2000) -> dict[str, int]:
    """Snapshot relative file paths and sizes under root (bounded)."""
    snap: dict[str, int] = {}
    if not root.exists():
        return snap
    count = 0
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in filenames:
            if count >= max_entries:
                return snap
            full = Path(dirpath) / fname
            try:
                rel = str(full.relative_to(root))
                snap[rel] = full.stat().st_size
                count += 1
            except OSError:
                continue
    return snap


def _diff_snapshots(before: dict[str, int], after: dict[str, int], max_list: int = 200) -> dict:
    created = sorted(k for k in after if k not in before)
    deleted = sorted(k for k in before if k not in after)
    modified = sorted(k for k in after if k in before and after[k] != before[k])
    total_bytes = sum(after[k] for k in created) + sum(
        max(0, after[k] - before[k]) for k in modified
    )
    return {
        "created_files": created[:max_list],
        "modified_files": modified[:max_list],
        "deleted_files": deleted[:max_list],
        "created_count": len(created),
        "modified_count": len(modified),
        "deleted_count": len(deleted),
        "total_bytes_written": total_bytes,
        "truncated": (len(created) > max_list or len(modified) > max_list or len(deleted) > max_list),
    }


def probe_sandbox_capabilities() -> dict:
    """Report which Linux isolation and telemetry backends are actually usable
    on the current host. Never assumes a binary on PATH works without a probe."""
    bwrap_path = shutil.which("bwrap")
    bwrap_usable = False
    bwrap_error = ""
    if bwrap_path:
        try:
            proc = subprocess.run(
                [bwrap_path, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
                 "--tmpfs", "/tmp", "--unshare-net", "--", "/bin/true"],
                capture_output=True, text=True, timeout=5, check=False,
            )
            bwrap_usable = proc.returncode == 0
            if not bwrap_usable:
                bwrap_error = (proc.stderr or "").strip()[:300]
        except (OSError, subprocess.SubprocessError) as exc:
            bwrap_error = f"{type(exc).__name__}: {exc}"
    return {
        "platform": os.name,
        "bwrap_installed": bool(bwrap_path),
        "bwrap_usable": bwrap_usable,
        "bwrap_error": bwrap_error,
        "systemd_run_installed": bool(shutil.which("systemd-run")),
        "unshare_installed": bool(shutil.which("unshare")),
        "docker_installed": bool(shutil.which("docker")),
        "podman_installed": bool(shutil.which("podman")),
        "bpftrace_installed": bool(shutil.which("bpftrace")),
        "strace_installed": bool(shutil.which("strace")),
        "is_root": hasattr(os, "geteuid") and os.geteuid() == 0,
        "recommended_backend": "bubblewrap" if bwrap_usable else ("docker" if shutil.which("docker") else "unavailable"),
    }
