"""Userspace loader for the PackageSentinel eBPF probe.

Two backends, in order of preference, for the dedicated Linux worker VM:

1. **libbpf** — compile ``ebpf/sentinel_probe.bpf.c`` with clang against a
   generated ``vmlinux.h``, load it through libbpf (ctypes), populate the
   ``tracked_cgroups`` map with the sandbox job's cgroup id, and poll the
   ring buffer into :class:`JobEventCorrelator`.
2. **bpftrace fallback** — generate an equivalent bpftrace program with an
   in-kernel cgroup filter and parse its output lines into the correlator.

Nothing here fakes success. :func:`check_capabilities` reports exactly
what is missing on the current machine, and every operation that needs a
missing tool raises :class:`EbpfUnavailable` with those reasons. Loading
eBPF requires root or CAP_BPF+CAP_PERFMON (or CAP_SYS_ADMIN on older
kernels) on the worker; it must never run on a developer/personal host
holding user data.
"""
from __future__ import annotations

import ctypes
import ctypes.util
import ipaddress
import os
import platform
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Sequence

from .ebpf_correlator import EVENT_TYPE_NAMES, CorrelatedEvent, JobEventCorrelator

# struct ps_event wire layout; must match ebpf/sentinel_probe.bpf.c.
EVENT_STRUCT_SIZE = 224


class EbpfUnavailable(RuntimeError):
    """Raised when a required tool/privilege is missing on this machine."""

    def __init__(self, missing: Sequence[str]):
        self.missing = list(missing)
        super().__init__("eBPF unavailable: " + "; ".join(self.missing))


@dataclass
class CapabilityReport:
    backend: Optional[str]  # "libbpf", "bpftrace", or None
    missing: List[str] = field(default_factory=list)
    details: Dict[str, object] = field(default_factory=dict)

    @property
    def available(self) -> bool:
        return self.backend is not None

    def require(self, backend: Optional[str] = None) -> None:
        if backend is not None and self.backend != backend:
            raise EbpfUnavailable(
                [f"backend {backend!r} unavailable (have {self.backend!r})"] + self.missing
            )
        if not self.available:
            raise EbpfUnavailable(self.missing or ["no eBPF backend available"])


def _effective_capabilities() -> int:
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("CapEff:"):
                return int(line.split()[1], 16)
    except (OSError, ValueError, IndexError):
        pass
    return 0


def _has_privileges() -> bool:
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        return True
    caps = _effective_capabilities()
    cap_sys_admin = 1 << 21
    cap_perfmon = 1 << 38
    cap_bpf = 1 << 39
    return bool(caps & cap_sys_admin) or bool(caps & cap_bpf and caps & cap_perfmon)


def _find_libbpf() -> Optional[str]:
    found = ctypes.util.find_library("bpf")
    if found:
        return found
    for candidate in (
        "/usr/lib/x86_64-linux-gnu/libbpf.so.1",
        "/usr/lib/aarch64-linux-gnu/libbpf.so.1",
        "/usr/lib64/libbpf.so.1",
        "/usr/lib/libbpf.so.1",
    ):
        if Path(candidate).exists():
            return candidate
    return None


def check_capabilities() -> CapabilityReport:
    """Report what this machine can actually do; never raises."""
    details: Dict[str, object] = {
        "platform": platform.platform(),
        "kernel": platform.release(),
        "clang": shutil.which("clang"),
        "bpftool": shutil.which("bpftool"),
        "bpftrace": shutil.which("bpftrace"),
        "libbpf": _find_libbpf(),
        "libbpf_headers": Path("/usr/include/bpf/bpf_helpers.h").exists(),
        "kernel_btf": Path("/sys/kernel/btf/vmlinux").exists(),
        "cgroup_v2": Path("/sys/fs/cgroup/cgroup.controllers").exists()
        or Path("/sys/fs/cgroup").exists(),
        "privileged": _has_privileges(),
        "euid": os.geteuid() if hasattr(os, "geteuid") else None,
    }
    missing: List[str] = []
    if not details["kernel_btf"]:
        missing.append("kernel BTF (/sys/kernel/btf/vmlinux) for vmlinux.h generation")
    if not details["privileged"]:
        missing.append("root or CAP_BPF+CAP_PERFMON privileges")
    if not details["cgroup_v2"]:
        missing.append("cgroup v2 hierarchy (/sys/fs/cgroup)")

    libbpf_missing = list(missing)
    if not details["clang"]:
        libbpf_missing.append("clang (compile sentinel_probe.bpf.c)")
    if not details["bpftool"]:
        libbpf_missing.append("bpftool (generate vmlinux.h)")
    if not details["libbpf"]:
        libbpf_missing.append("libbpf.so (load probe / poll ring buffer)")
    if not details["libbpf_headers"]:
        libbpf_missing.append("libbpf headers (/usr/include/bpf, package libbpf-dev)")

    if not libbpf_missing:
        return CapabilityReport(backend="libbpf", missing=[], details=details)
    if details["bpftrace"] and details["privileged"] and details["cgroup_v2"]:
        return CapabilityReport(backend="bpftrace", missing=libbpf_missing, details=details)
    bpftrace_missing = list(missing)
    if not details["bpftrace"]:
        bpftrace_missing.append("bpftrace (fallback backend)")
    return CapabilityReport(backend=None, missing=libbpf_missing + bpftrace_missing, details=details)


# ---------------------------------------------------------------------------
# Build steps (worker VM)
# ---------------------------------------------------------------------------

def generate_vmlinux_h(output: Path) -> Path:
    report = check_capabilities()
    missing = []
    if not report.details["bpftool"]:
        missing.append("bpftool (generate vmlinux.h)")
    if not report.details["kernel_btf"]:
        missing.append("kernel BTF (/sys/kernel/btf/vmlinux)")
    if missing:
        raise EbpfUnavailable(missing)
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.open("wb") as fh:
        subprocess.run(
            ["bpftool", "btf", "dump", "file", "/sys/kernel/btf/vmlinux", "format", "c"],
            stdout=fh, check=True, timeout=120,
        )
    return output


def compile_probe(source: Path, output: Path, include_dirs: Sequence[Path] = ()) -> Path:
    report = check_capabilities()
    missing = []
    if not report.details["clang"]:
        missing.append("clang (compile sentinel_probe.bpf.c)")
    if not report.details["libbpf_headers"]:
        missing.append("libbpf headers (/usr/include/bpf, package libbpf-dev)")
    if not any((Path(d) / "vmlinux.h").exists() for d in include_dirs) and not (
        source.parent / "vmlinux.h"
    ).exists():
        missing.append("vmlinux.h (run generate_vmlinux_h / make -C ebpf vmlinux.h)")
    if missing:
        raise EbpfUnavailable(missing)
    cmd = ["clang", "-target", "bpf", "-O2", "-g", "-Wall"]
    for directory in include_dirs:
        cmd.append(f"-I{directory}")
    cmd += ["-c", str(source), "-o", str(output)]
    subprocess.run(cmd, check=True, timeout=300, capture_output=True, text=True)
    return output


# ---------------------------------------------------------------------------
# Event decoding (shared by libbpf ring buffer and tests)
# ---------------------------------------------------------------------------

class _PsEvent(ctypes.Structure):
    _fields_ = [
        ("timestamp_ns", ctypes.c_uint64),
        ("cgroup_id", ctypes.c_uint64),
        ("start_time_ns", ctypes.c_uint64),
        ("parent_start_time_ns", ctypes.c_uint64),
        ("pid", ctypes.c_uint32),
        ("ppid", ctypes.c_uint32),
        ("uid", ctypes.c_uint32),
        ("event_type", ctypes.c_uint32),
        ("family", ctypes.c_uint32),
        ("port", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("addr", ctypes.c_uint8 * 16),
        ("comm", ctypes.c_char * 16),
        ("target", ctypes.c_char * 128),
    ]


assert ctypes.sizeof(_PsEvent) == EVENT_STRUCT_SIZE, ctypes.sizeof(_PsEvent)


def format_address(family: int, addr: bytes, port: int) -> str:
    try:
        if family == 2:
            return f"{ipaddress.IPv4Address(addr[:4])}:{port}"
        if family == 10:
            return f"[{ipaddress.IPv6Address(addr[:16])}]:{port}"
    except ValueError:
        return ""
    return ""


def decode_event(raw: bytes) -> Dict[str, object]:
    if len(raw) < EVENT_STRUCT_SIZE:
        raise ValueError(f"event too short: {len(raw)} < {EVENT_STRUCT_SIZE}")
    event = _PsEvent.from_buffer_copy(raw[:EVENT_STRUCT_SIZE])
    addr = bytes(event.addr)
    return {
        "timestamp_ns": event.timestamp_ns,
        "cgroup_id": event.cgroup_id,
        "start_time_ns": event.start_time_ns,
        "parent_start_time_ns": event.parent_start_time_ns,
        "pid": event.pid,
        "ppid": event.ppid,
        "uid": event.uid,
        "event_type": EVENT_TYPE_NAMES.get(event.event_type, f"unknown_{event.event_type}"),
        "family": event.family,
        "port": event.port,
        "addr": format_address(event.family, addr, event.port),
        "flags": event.flags,
        "comm": event.comm.decode("utf-8", "replace"),
        "target": event.target.decode("utf-8", "replace"),
    }


def feed_correlator(correlator: JobEventCorrelator, decoded: Dict[str, object]) -> Optional[CorrelatedEvent]:
    target = str(decoded.get("target") or decoded.get("addr") or "")
    return correlator.ingest_raw_event(
        timestamp_ns=int(decoded["timestamp_ns"]),
        cgroup_id=int(decoded["cgroup_id"]),
        pid=int(decoded["pid"]),
        ppid=int(decoded["ppid"]),
        event_type=str(decoded["event_type"]),
        comm=str(decoded["comm"]),
        target=target,
        start_time_ns=int(decoded.get("start_time_ns") or 0),
        parent_start_time_ns=int(decoded.get("parent_start_time_ns") or 0),
        family=int(decoded.get("family") or 0),
        port=int(decoded.get("port") or 0),
        addr=str(decoded.get("addr") or ""),
        flags=int(decoded.get("flags") or 0),
    )


# ---------------------------------------------------------------------------
# bpftrace fallback
# ---------------------------------------------------------------------------

_SENSITIVE_PATTERNS = (
    ".ssh/", ".aws/", ".npmrc", ".pypirc", "id_rsa", ".netrc",
    "credentials", ".docker/config", ".kube/config", ".gnupg/",
)


def generate_bpftrace_program(cgroup_ids: Sequence[int]) -> str:
    """bpftrace equivalent of the BPF probe, filtered to job cgroups.

    Output lines (target last, may contain spaces):
      PS_EVENT|<type>|<ts_ns>|<cgroup_id>|<pid>|<ppid>|<start_ns>|<parent_start_ns>|<comm>|<target>
    Requires bpftrace with BTF support for curtask field access.
    """
    if not cgroup_ids:
        raise ValueError("at least one cgroup id is required; refusing unfiltered tracing")
    cgroup_filter = " || ".join(f"cgroup == {int(cgid)}" for cgid in cgroup_ids)
    sensitive = " || ".join(
        f'strcontains(str(args.filename), "{pattern}")' for pattern in _SENSITIVE_PATTERNS
    )
    header = (
        'printf("PS_EVENT|%s|%llu|%llu|%d|%d|%llu|%llu|%s|", '
        '"TYPE", nsecs, cgroup, pid, curtask->real_parent->tgid, '
        "curtask->start_time, curtask->real_parent->start_time, comm);"
    )

    def emit(event_type: str, target_printf: str) -> str:
        return header.replace('"TYPE"', f'"{event_type}"') + "\n    " + target_printf

    nl = "\\\\n"
    cgroup_list = ", ".join(str(int(c)) for c in cgroup_ids)
    execve_line = emit("execve", 'printf("%s' + nl + '", str(args.filename));')
    connect4_line = emit("connect", 'printf("%s:%d' + nl + '", ntop($sa->sin_addr.s_addr), bswap($sa->sin_port));')
    connect6_line = emit("connect", 'printf("[%s]:%d' + nl + '", ntop($sa6->sin6_addr), bswap($sa6->sin6_port));')
    connect_un_line = emit("connect", 'printf("%s' + nl + '", str(args.uservaddr + 2));')
    openat_line = emit("openat_sensitive", 'printf("%s' + nl + '", str(args.filename));')
    unlinkat_line = emit("unlinkat", 'printf("%s' + nl + '", str(args.pathname));')

    return f"""// Generated by packagesentinel.telemetry.loader — do not edit by hand.
// Filtered to sandbox job cgroup(s): {cgroup_list}
BEGIN {{ printf("PS_READY{nl}"); }}

tracepoint:sched:sched_process_exec
/({cgroup_filter})/
{{
    {execve_line}
}}

tracepoint:syscalls:sys_enter_connect
/({cgroup_filter})/
{{
    $family = *(uint16 *)args.uservaddr;
    if ($family == 2) {{
        $sa = (struct sockaddr_in *)args.uservaddr;
        {connect4_line}
    }} else if ($family == 10) {{
        $sa6 = (struct sockaddr_in6 *)args.uservaddr;
        {connect6_line}
    }} else if ($family == 1) {{
        {connect_un_line}
    }}
}}

tracepoint:syscalls:sys_enter_openat
/({cgroup_filter}) && ({sensitive})/
{{
    {openat_line}
}}

tracepoint:syscalls:sys_enter_unlinkat
/({cgroup_filter})/
{{
    {unlinkat_line}
}}
"""


def parse_bpftrace_line(line: str) -> Optional[Dict[str, object]]:
    line = line.rstrip("\n")
    if not line.startswith("PS_EVENT|"):
        return None
    parts = line.split("|", 9)
    if len(parts) != 10:
        return None
    _, event_type, ts, cgid, pid, ppid, start, parent_start, comm, target = parts
    try:
        return {
            "timestamp_ns": int(ts),
            "cgroup_id": int(cgid),
            "pid": int(pid),
            "ppid": int(ppid),
            "start_time_ns": int(start),
            "parent_start_time_ns": int(parent_start),
            "event_type": event_type,
            "comm": comm,
            "target": target,
            "family": 0,
            "port": 0,
            "addr": target if event_type == "connect" else "",
            "flags": 0,
        }
    except ValueError:
        return None


class BpftraceRunner:
    """Run the generated bpftrace program for one job and feed the correlator."""

    def __init__(self, correlator: JobEventCorrelator):
        self.correlator = correlator
        self._process: Optional[subprocess.Popen] = None

    def start(self, cgroup_ids: Sequence[int]) -> None:
        report = check_capabilities()
        if not report.details["bpftrace"]:
            raise EbpfUnavailable(["bpftrace (fallback backend)"] + report.missing)
        if not report.details["privileged"]:
            raise EbpfUnavailable(["root or CAP_BPF+CAP_PERFMON privileges"])
        program = generate_bpftrace_program(cgroup_ids)
        self._process = subprocess.Popen(
            ["bpftrace", "-q", "-B", "line", "-e", program],
            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )

    def poll_lines(self, max_lines: int = 1000) -> List[CorrelatedEvent]:
        if self._process is None or self._process.stdout is None:
            raise EbpfUnavailable(["bpftrace runner not started"])
        events: List[CorrelatedEvent] = []
        for _ in range(max_lines):
            line = self._process.stdout.readline()
            if not line:
                break
            decoded = parse_bpftrace_line(line)
            if decoded is None:
                continue
            event = feed_correlator(self.correlator, decoded)
            if event is not None:
                events.append(event)
        return events

    def stop(self) -> None:
        if self._process is not None:
            self._process.terminate()
            try:
                self._process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                self._process.kill()
                self._process.wait(timeout=5)
            self._process = None


# ---------------------------------------------------------------------------
# libbpf backend (worker VM only; untestable where libbpf is absent)
# ---------------------------------------------------------------------------

_RingBufferCallback = ctypes.CFUNCTYPE(
    ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t
)


class LibbpfLoader:
    """Load sentinel_probe.bpf.o via libbpf, track job cgroups, poll events.

    All entry points check capabilities first and raise EbpfUnavailable
    instead of pretending to trace. ``close()`` detaches programs and
    releases the object; the caller owns job registration in the correlator.
    """

    def __init__(self, correlator: JobEventCorrelator, object_path: Path):
        self.correlator = correlator
        self.object_path = Path(object_path)
        self._lib: Optional[ctypes.CDLL] = None
        self._obj = None
        self._links: List[int] = []
        self._ring_buffer = None
        self._pending: List[Dict[str, object]] = []
        self._callback = _RingBufferCallback(self._on_event)

    def _on_event(self, _ctx, data, size) -> int:
        try:
            raw = ctypes.string_at(data, size)
            self._pending.append(decode_event(raw))
        except Exception:
            return -1
        return 0

    def load(self) -> None:
        report = check_capabilities()
        report.require("libbpf")
        if not self.object_path.exists():
            raise EbpfUnavailable([f"compiled probe object not found: {self.object_path}"])
        lib = ctypes.CDLL(str(report.details["libbpf"]))
        self._lib = lib
        lib.bpf_object__open_file.restype = ctypes.c_void_p
        lib.bpf_object__open_file.argtypes = [ctypes.c_char_p, ctypes.c_void_p]
        lib.bpf_object__load.argtypes = [ctypes.c_void_p]
        lib.bpf_object__find_map_by_name.restype = ctypes.c_void_p
        lib.bpf_object__find_map_by_name.argtypes = [ctypes.c_void_p, ctypes.c_char_p]
        lib.bpf_map__fd.argtypes = [ctypes.c_void_p]
        lib.bpf_map_update_elem.argtypes = [
            ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_uint64,
        ]
        lib.bpf_map_delete_elem.argtypes = [ctypes.c_int, ctypes.c_void_p]
        lib.bpf_object__next_program.restype = ctypes.c_void_p
        lib.bpf_object__next_program.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        lib.bpf_program__attach.restype = ctypes.c_void_p
        lib.bpf_program__attach.argtypes = [ctypes.c_void_p]
        lib.ring_buffer__new.restype = ctypes.c_void_p
        lib.ring_buffer__new.argtypes = [
            ctypes.c_int, _RingBufferCallback, ctypes.c_void_p, ctypes.c_void_p,
        ]
        lib.ring_buffer__poll.argtypes = [ctypes.c_void_p, ctypes.c_int]

        obj = lib.bpf_object__open_file(str(self.object_path).encode(), None)
        if not obj:
            raise EbpfUnavailable([f"libbpf could not open {self.object_path}"])
        self._obj = obj
        if lib.bpf_object__load(obj) != 0:
            self.close()
            raise EbpfUnavailable(["libbpf failed to load probe (verifier or privilege error)"])

        events_map = lib.bpf_object__find_map_by_name(obj, b"events")
        if not events_map:
            self.close()
            raise EbpfUnavailable(["probe object has no 'events' ring buffer map"])
        self._ring_buffer = lib.ring_buffer__new(
            lib.bpf_map__fd(events_map), self._callback, None, None
        )
        if not self._ring_buffer:
            self.close()
            raise EbpfUnavailable(["libbpf could not create ring buffer consumer"])

        program = lib.bpf_object__next_program(obj, None)
        while program:
            link = lib.bpf_program__attach(program)
            if not link:
                self.close()
                raise EbpfUnavailable(["libbpf failed to attach a probe program"])
            self._links.append(link)
            program = lib.bpf_object__next_program(obj, program)

    def _tracked_cgroups_fd(self) -> int:
        assert self._lib is not None and self._obj is not None
        tracked = self._lib.bpf_object__find_map_by_name(self._obj, b"tracked_cgroups")
        if not tracked:
            raise EbpfUnavailable(["probe object has no 'tracked_cgroups' map"])
        return self._lib.bpf_map__fd(tracked)

    def track_cgroup(self, cgroup_id: int) -> None:
        if self._lib is None:
            raise EbpfUnavailable(["probe not loaded"])
        key = ctypes.c_uint64(cgroup_id)
        value = ctypes.c_uint32(1)
        rc = self._lib.bpf_map_update_elem(
            self._tracked_cgroups_fd(), ctypes.byref(key), ctypes.byref(value), 0
        )
        if rc != 0:
            raise EbpfUnavailable([f"failed to add cgroup {cgroup_id} to tracked_cgroups"])

    def untrack_cgroup(self, cgroup_id: int) -> None:
        if self._lib is None:
            return
        key = ctypes.c_uint64(cgroup_id)
        self._lib.bpf_map_delete_elem(self._tracked_cgroups_fd(), ctypes.byref(key))

    def poll(self, timeout_ms: int = 100) -> List[CorrelatedEvent]:
        if self._lib is None or not self._ring_buffer:
            raise EbpfUnavailable(["probe not loaded"])
        self._pending = []
        self._lib.ring_buffer__poll(self._ring_buffer, timeout_ms)
        events = []
        for decoded in self._pending:
            event = feed_correlator(self.correlator, decoded)
            if event is not None:
                events.append(event)
        return events

    def close(self) -> None:
        if self._lib is None:
            return
        lib = self._lib
        if self._ring_buffer:
            lib.ring_buffer__free(ctypes.c_void_p(self._ring_buffer))
            self._ring_buffer = None
        for link in self._links:
            lib.bpf_link__destroy(ctypes.c_void_p(link))
        self._links = []
        if self._obj:
            lib.bpf_object__close(ctypes.c_void_p(self._obj))
            self._obj = None
        self._lib = None


if __name__ == "__main__":
    import json
    import sys

    report = check_capabilities()
    print(json.dumps(
        {"backend": report.backend, "missing": report.missing, "details": report.details},
        indent=2, default=str,
    ))
    sys.exit(0 if report.available else 2)
