from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import tempfile
import time
import selectors
import threading
from collections import Counter, deque
from pathlib import Path

from packagesentinel.config import settings
from packagesentinel.models import RuntimeEvent


EVENT_RE = re.compile(r"PS_EVENT\|(?P<kind>[A-Z]+)\|pid=(?P<pid>\d+)\|comm=(?P<comm>[^|]*)\|target=(?P<target>.*)$")
BPF_PROGRAM = Path(__file__).with_name("bpftrace.bt")
ENTRYPOINT = Path(__file__).with_name("entrypoint.py")


def _parse_bpf_output(output: str) -> list[RuntimeEvent]:
    events: list[RuntimeEvent] = []
    for line in output.splitlines():
        match = EVENT_RE.search(line.strip())
        if not match:
            continue
        events.append(RuntimeEvent(
            event_type=match.group("kind"), pid=int(match.group("pid")),
            process=match.group("comm"), target=match.group("target")[:500], raw=line[:1000],
        ))
    return events


class BPFTraceSession:
    def __init__(self, enabled: bool):
        self.enabled = enabled
        self.process: subprocess.Popen | None = None
        self.status = "disabled"
        self.stderr = ""
        self._stdout_lines: deque[str] = deque(maxlen=12000)
        self._stderr_lines: deque[str] = deque(maxlen=200)
        self._stdout_total = 0
        self._stderr_total = 0
        self._reader_threads: list[threading.Thread] = []

    def _drain(self, stream, target: deque, counter_name: str) -> None:
        for line in iter(stream.readline, ""):
            target.append(line.rstrip("\n"))
            if counter_name == "stdout":
                self._stdout_total += 1
            else:
                self._stderr_total += 1
        stream.close()

    def start(self) -> None:
        if not self.enabled:
            self.status = "disabled_by_configuration"
            return
        if os.name != "posix" or not Path("/proc/sys/kernel").exists():
            self.status = "unsupported_platform"
            return
        executable = shutil.which("bpftrace")
        if not executable:
            self.status = "bpftrace_not_installed"
            return
        if hasattr(os, "geteuid") and os.geteuid() != 0:
            self.status = "insufficient_privileges"
            return
        try:
            self.process = subprocess.Popen(
                [executable, "-q", "-B", "line", str(BPF_PROGRAM)],
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, bufsize=1,
            )
            assert self.process.stdout is not None and self.process.stderr is not None
            out_thread = threading.Thread(target=self._drain, args=(self.process.stdout, self._stdout_lines, "stdout"), daemon=True)
            err_thread = threading.Thread(target=self._drain, args=(self.process.stderr, self._stderr_lines, "stderr"), daemon=True)
            self._reader_threads = [out_thread, err_thread]
            for thread in self._reader_threads:
                thread.start()
            time.sleep(0.8)
            if self.process.poll() is not None:
                for thread in self._reader_threads:
                    thread.join(timeout=1)
                self.stderr = "\n".join(self._stderr_lines)[-2000:]
                self.status = "failed_to_attach"
                self.process = None
            else:
                self.status = "running"
        except (OSError, subprocess.SubprocessError) as exc:
            self.status = f"start_error: {type(exc).__name__}: {exc}"
            self.process = None

    def stop(self) -> tuple[list[RuntimeEvent], str]:
        if not self.process:
            return [], self.status
        try:
            if self.process.poll() is None:
                self.process.send_signal(signal.SIGINT)
            try:
                self.process.wait(timeout=8)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=3)
            for thread in self._reader_threads:
                thread.join(timeout=2)
            self.stderr = "\n".join(self._stderr_lines)[-2000:]
            output = "\n".join(self._stdout_lines)
            events = _parse_bpf_output(output)
            status = "completed" if self.process.returncode in (0, -signal.SIGINT, 130) else "stopped_with_error"
            return events, status
        except (OSError, subprocess.SubprocessError) as exc:
            self.stderr = f"{type(exc).__name__}: {exc}"
            return [], "stop_error"


def _run_bounded(command: list[str], timeout: int, max_capture: int = 12_000) -> dict:
    """Run a command while continuously draining stdout/stderr and retaining bounded tails."""
    process = subprocess.Popen(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=False)
    assert process.stdout is not None and process.stderr is not None
    selector = selectors.DefaultSelector()
    selector.register(process.stdout, selectors.EVENT_READ, "stdout")
    selector.register(process.stderr, selectors.EVENT_READ, "stderr")
    tails = {"stdout": bytearray(), "stderr": bytearray()}
    deadline = time.monotonic() + timeout
    timed_out = False
    while selector.get_map():
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            timed_out = True
            process.kill()
            break
        for key, _ in selector.select(timeout=min(0.2, remaining)):
            stream = key.fileobj
            assert not isinstance(stream, int)
            chunk = os.read(stream.fileno(), 8192)
            if not chunk:
                selector.unregister(stream)
                stream.close()  # type: ignore[attr-defined]
                continue
            buffer = tails[key.data]
            buffer.extend(chunk)
            if len(buffer) > max_capture:
                del buffer[:-max_capture]
    if timed_out:
        process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=3)
    selector.close()
    return {
        "return_code": process.returncode,
        "timed_out": timed_out,
        "stdout": tails["stdout"].decode("utf-8", errors="replace"),
        "stderr": tails["stderr"].decode("utf-8", errors="replace"),
    }


class SandboxRunner:
    """Run package installation only inside a hardened, network-disabled Docker container.

    eBPF runs on the dedicated Linux worker host, outside the untrusted container.
    A production deployment should use one disposable VM per analysis job.
    """

    def __init__(self, docker_image: str | None = None):
        self.docker_image = docker_image or settings.docker_image

    def run_install(self, ecosystem: str, artifact_path: Path) -> dict:
        if os.name != "posix":
            return {"status": "not_run", "reason": "The sandbox worker must run on Linux.", "ebpf_status": "unsupported_platform", "events": []}
        docker = shutil.which("docker")
        if not docker:
            return {"status": "not_run", "reason": "Docker CLI is not installed on the Linux worker.", "ebpf_status": "not_started", "events": []}
        inspect = subprocess.run([docker, "image", "inspect", self.docker_image], capture_output=True, text=True)
        if inspect.returncode != 0:
            return {"status": "not_run", "reason": f"Sandbox image is missing: {self.docker_image}. Build it using deploy/Dockerfile.sandbox.", "ebpf_status": "not_started", "events": []}

        with tempfile.TemporaryDirectory(prefix="ps-job-") as job_dir:
            job_path = Path(job_dir)
            artifact_copy = job_path / artifact_path.name
            shutil.copyfile(artifact_path, artifact_copy)
            artifact_copy.chmod(0o444)
            tracer = BPFTraceSession(settings.enable_bpftrace)
            tracer.start()
            cmd = [
                docker, "run", "--rm", "--network=none", "--ipc=none",
                "--cap-drop=ALL", "--security-opt=no-new-privileges:true",
                "--pids-limit=64", "--memory=768m", "--memory-swap=768m", "--cpus=1.0",
                "--ulimit", "nofile=256:256", "--read-only", "--user=65534:65534",
                "--tmpfs", "/tmp:rw,nosuid,nodev,size=256m,uid=65534,gid=65534,mode=1777",
                "--tmpfs", "/work:rw,nosuid,nodev,size=512m,uid=65534,gid=65534,mode=1777",
                "--mount", f"type=bind,source={job_path},target=/input,readonly",
                "--env", "HOME=/tmp", "--env", "TMPDIR=/tmp", "--env", "npm_config_cache=/tmp/npm-cache",
                "--entrypoint", "/opt/venv/bin/python", self.docker_image,
                "/opt/packagesentinel/entrypoint.py", "--ecosystem", ecosystem,
                "--artifact", f"/input/{artifact_copy.name}",
            ]
            started = time.monotonic()
            cidfile = job_path / "container.id"
            cmd[2:2] = ["--cidfile", str(cidfile)]
            try:
                completed = _run_bounded(cmd, timeout=270)
                return_code = completed["return_code"]
                stdout = completed["stdout"]
                stderr = completed["stderr"]
                status = "timeout" if completed["timed_out"] else ("completed" if return_code == 0 else "failed_or_incomplete")
                if completed["timed_out"] and cidfile.exists():
                    container_id = cidfile.read_text(encoding="utf-8").strip()
                    if container_id:
                        subprocess.run([docker, "kill", container_id], capture_output=True, timeout=10)
                        subprocess.run([docker, "rm", "-f", container_id], capture_output=True, timeout=10)
            except (OSError, subprocess.SubprocessError) as exc:
                return_code = None
                stdout = ""
                stderr = f"{type(exc).__name__}: {exc}"
                status = "runner_error"
            events, ebpf_stop_status = tracer.stop()
            duration = round(time.monotonic() - started, 2)

        return {
            "status": status,
            "exit_code": return_code,
            "duration_seconds": duration,
            "stdout": stdout,
            "stderr": stderr,
            "ebpf_status": ebpf_stop_status if tracer.status == "running" else tracer.status,
            "ebpf_stderr": tracer.stderr,
            "events": [event.model_dump() for event in events],
            "event_counts": dict(Counter(event.event_type for event in events)),
            "network_mode": "none",
            "container_hardening": ["cap-drop=ALL", "no-new-privileges", "read-only rootfs", "pids limit", "memory limit", "CPU limit", "no network", "non-root user", "temporary writable mounts"],
        }


def runtime_delta(previous: dict | None, candidate: dict | None) -> dict:
    previous_events = (previous or {}).get("events") or []
    candidate_events = (candidate or {}).get("events") or []
    def sig(event: dict) -> tuple:
        return (event.get("event_type"), event.get("process"), event.get("target"))
    prev_counts = Counter(sig(x) for x in previous_events)
    cand_counts = Counter(sig(x) for x in candidate_events)
    new_events = []
    for signature, count in cand_counts.items():
        delta = count - prev_counts.get(signature, 0)
        if delta > 0:
            new_events.append({"event_type": signature[0], "process": signature[1], "target": signature[2], "new_count": delta})
    return {
        "previous_status": (previous or {}).get("status", "not_run"),
        "candidate_status": (candidate or {}).get("status", "not_run"),
        "previous_ebpf_status": (previous or {}).get("ebpf_status", "not_run"),
        "candidate_ebpf_status": (candidate or {}).get("ebpf_status", "not_run"),
        "new_events": new_events[:500],
        "new_event_counts": dict(Counter(item["event_type"] for item in new_events for _ in range(item["new_count"]))),
        "previous_event_counts": (previous or {}).get("event_counts", {}),
        "candidate_event_counts": (candidate or {}).get("event_counts", {}),
        "candidate_stdout": (candidate or {}).get("stdout", ""),
        "candidate_stderr": (candidate or {}).get("stderr", ""),
    }
