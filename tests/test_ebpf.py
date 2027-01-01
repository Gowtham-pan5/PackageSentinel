"""eBPF telemetry tests: correlator, loader helpers, probe source.

No root, network, Docker, or kernel BPF needed. Loading the probe itself
can only be verified on the dedicated worker VM (see ebpf/README.md).
"""
import struct
import tempfile
import threading
from pathlib import Path

import pytest

from packagesentinel.telemetry.ebpf_correlator import (
    EVENT_TYPE_NAMES,
    JobEventCorrelator,
    normalize_event_type,
)
from packagesentinel.telemetry.loader import (
    EVENT_STRUCT_SIZE,
    BpftraceRunner,
    EbpfUnavailable,
    check_capabilities,
    compile_probe,
    decode_event,
    feed_correlator,
    format_address,
    generate_bpftrace_program,
    generate_vmlinux_h,
    parse_bpftrace_line,
)

PROJECT_ROOT = Path(__file__).resolve().parents[1]
PROBE_SOURCE = PROJECT_ROOT / "ebpf" / "sentinel_probe.bpf.c"


def _correlator_with_job(max_events=10_000):
    correlator = JobEventCorrelator(max_events_per_job=max_events)
    tmp = tempfile.mkdtemp()
    cgid = correlator.register_job("job1", "durabletask", tmp)
    return correlator, cgid


def test_event_type_mapping():
    assert EVENT_TYPE_NAMES == {
        1: "execve",
        2: "connect",
        3: "openat_sensitive",
        4: "unlinkat",
    }
    assert normalize_event_type(2) == "connect"
    assert normalize_event_type("3") == "openat_sensitive"
    assert normalize_event_type("EXECVE") == "execve"
    assert normalize_event_type(99) == "unknown_99"


def test_correlator_lineage_and_host_noise():
    correlator, cgid = _correlator_with_job()
    correlator.ingest_raw_event(1, cgid, 100, 1, 1, "pip", "/usr/bin/pip",
                                start_time_ns=1000)
    correlator.ingest_raw_event(2, cgid, 101, 100, "execve", "sh", "/bin/sh",
                                start_time_ns=2000, parent_start_time_ns=1000)
    event = correlator.ingest_raw_event(
        3, cgid, 102, 101, 2, "curl", "1.2.3.4:443",
        start_time_ns=3000, parent_start_time_ns=2000,
        family=2, port=443, addr="1.2.3.4:443",
    )
    assert event is not None
    assert event.event_type == "connect"
    assert event.ancestry == ["pip(100)", "sh(101)"]
    # Unknown cgroup = host noise, dropped.
    assert correlator.ingest_raw_event(4, 999999, 200, 1, 1, "ls", "/bin/ls") is None
    assert len(correlator.get_events_for_job("job1")) == 3


def test_correlator_pid_reuse_does_not_inherit_ancestry():
    correlator, cgid = _correlator_with_job()
    # First incarnation of pid 100, parent of pid 101.
    correlator.ingest_raw_event(1, cgid, 100, 1, 1, "pip", "/usr/bin/pip",
                                start_time_ns=1000)
    correlator.ingest_raw_event(2, cgid, 101, 100, 1, "sh", "/bin/sh",
                                start_time_ns=2000, parent_start_time_ns=1000)
    # PID 100 is reused by an unrelated process with a later start time.
    correlator.ingest_raw_event(3, cgid, 100, 1, 1, "gcc", "/usr/bin/gcc",
                                start_time_ns=9000)
    # A child of the *original* pip (parent start 1000) still resolves to pip,
    # not to the reused gcc pid.
    event = correlator.ingest_raw_event(
        4, cgid, 103, 100, 3, "python", "/home/x/.ssh/id_rsa",
        start_time_ns=9500, parent_start_time_ns=1000,
    )
    assert event is not None
    assert event.ancestry == ["pip(100)"]
    # A child of the reused pid resolves to gcc.
    event2 = correlator.ingest_raw_event(
        5, cgid, 104, 100, 1, "cc1", "/usr/lib/cc1",
        start_time_ns=9600, parent_start_time_ns=9000,
    )
    assert event2 is not None
    assert event2.ancestry == ["gcc(100)"]


def test_correlator_bounded_storage_counts_drops():
    correlator, cgid = _correlator_with_job(max_events=3)
    stored = []
    for i in range(5):
        event = correlator.ingest_raw_event(
            i, cgid, 100 + i, 1, 1, "proc", f"/bin/p{i}", start_time_ns=1000 + i,
        )
        assert event is not None
        stored.append(event.stored)
    assert stored == [True, True, True, False, False]
    assert len(correlator.get_events_for_job("job1")) == 3
    assert correlator.get_dropped_count("job1") == 2


def test_correlator_unregister_cleans_lineage_keeps_events():
    correlator, cgid = _correlator_with_job()
    correlator.ingest_raw_event(1, cgid, 100, 1, 1, "pip", "/usr/bin/pip",
                                start_time_ns=1000)
    correlator.unregister_job(cgid)
    assert correlator.active_jobs() == []
    # No longer attributed.
    assert correlator.ingest_raw_event(2, cgid, 101, 100, 1, "sh", "/bin/sh",
                                       start_time_ns=2000,
                                       parent_start_time_ns=1000) is None
    # Evidence remains readable unless explicitly dropped.
    assert len(correlator.get_events_for_job("job1")) == 1
    # Re-registering the same cgroup starts with clean lineage (no pip parent).
    correlator.register_job_cgroup_id("job2", "requests", cgid)
    event = correlator.ingest_raw_event(3, cgid, 101, 100, 1, "sh", "/bin/sh",
                                        start_time_ns=2000,
                                        parent_start_time_ns=1000)
    assert event is not None
    assert event.ancestry == []
    correlator.unregister_job(cgid, drop_events=True)
    assert correlator.get_events_for_job("job2") == []


def test_correlator_thread_safety_smoke():
    correlator, cgid = _correlator_with_job(max_events=100_000)

    def worker(base):
        for i in range(250):
            correlator.ingest_raw_event(
                i, cgid, base + i, 1, 1, "proc", "/bin/x",
                start_time_ns=base * 1000 + i,
            )

    threads = [threading.Thread(target=worker, args=(n * 1000,)) for n in range(4)]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    assert len(correlator.get_events_for_job("job1")) == 1000
    assert correlator.get_dropped_count("job1") == 0


def test_capability_check_is_structured_and_honest():
    report = check_capabilities()
    assert report.backend in (None, "libbpf", "bpftrace")
    assert isinstance(report.missing, list)
    for key in ("clang", "bpftool", "bpftrace", "libbpf", "kernel_btf",
                "cgroup_v2", "privileged"):
        assert key in report.details
    if not report.available:
        assert report.missing, "unavailable must come with reasons"
        with pytest.raises(EbpfUnavailable):
            report.require()


def test_build_helpers_fail_honestly_without_tools(tmp_path):
    report = check_capabilities()
    if not report.details["bpftool"] or not report.details["kernel_btf"]:
        with pytest.raises(EbpfUnavailable):
            generate_vmlinux_h(tmp_path / "vmlinux.h")
    if not report.details["libbpf_headers"]:
        with pytest.raises(EbpfUnavailable):
            compile_probe(PROBE_SOURCE, tmp_path / "probe.bpf.o",
                          include_dirs=[tmp_path])


def test_bpftrace_program_has_cgroup_filter_and_all_probes():
    program = generate_bpftrace_program([424242, 515151])
    assert "cgroup == 424242" in program
    assert "cgroup == 515151" in program
    assert "tracepoint:sched:sched_process_exec" in program
    assert "tracepoint:syscalls:sys_enter_connect" in program
    assert "tracepoint:syscalls:sys_enter_openat" in program
    assert "tracepoint:syscalls:sys_enter_unlinkat" in program
    for pattern in (".ssh/", ".aws/", ".npmrc", "id_rsa", "credentials"):
        assert pattern in program
    with pytest.raises(ValueError):
        generate_bpftrace_program([])  # never unfiltered host tracing


def test_bpftrace_line_round_trip_into_correlator():
    correlator, cgid = _correlator_with_job()
    line = f"PS_EVENT|connect|123|{cgid}|102|101|3000|2000|curl|1.2.3.4:443"
    decoded = parse_bpftrace_line(line)
    assert decoded is not None
    assert decoded["event_type"] == "connect"
    assert decoded["start_time_ns"] == 3000
    event = feed_correlator(correlator, decoded)
    assert event is not None
    assert event.target == "1.2.3.4:443"
    assert parse_bpftrace_line("PS_READY") is None
    assert parse_bpftrace_line("garbage") is None
    assert parse_bpftrace_line("PS_EVENT|connect|notanint") is None


def test_decode_event_wire_layout():
    raw = struct.pack(
        "<QQQQIIIIIII", 111, 222, 333, 444, 100, 99, 1000, 2, 2, 443, 0,
    )
    raw += bytes([1, 2, 3, 4]) + b"\x00" * 12
    raw += b"curl\x00" + b"\x00" * 11
    raw += b"\x00" * 128
    raw += b"\x00" * 4  # tail padding to 8-byte alignment
    assert len(raw) == EVENT_STRUCT_SIZE
    decoded = decode_event(raw)
    assert decoded["timestamp_ns"] == 111
    assert decoded["cgroup_id"] == 222
    assert decoded["start_time_ns"] == 333
    assert decoded["event_type"] == "connect"
    assert decoded["addr"] == "1.2.3.4:443"
    assert decoded["comm"] == "curl"
    assert format_address(10, bytes(16), 80) == "[::]:80"
    with pytest.raises(ValueError):
        decode_event(b"short")


def test_probe_source_has_all_probes_and_cgroup_gating():
    source = PROBE_SOURCE.read_text()
    for section in (
        'SEC("tracepoint/sched/sched_process_exec")',
        'SEC("tracepoint/syscalls/sys_enter_connect")',
        'SEC("tracepoint/syscalls/sys_enter_openat")',
        'SEC("tracepoint/syscalls/sys_enter_unlinkat")',
    ):
        assert section in source
    # Every handler gates on the tracked-cgroups map.
    assert source.count("is_tracked_cgroup(cgid)") == 4
    assert "bpf_get_current_cgroup_id()" in source
    assert "tracked_cgroups" in source
    assert "BPF_MAP_TYPE_RINGBUF" in source
    assert "dropped_events" in source
    assert "start_time" in source
    # Connect destination parsing + sensitive path filter.
    assert "bpf_ntohs" in source
    for pattern in (".ssh/", ".aws/", ".npmrc", ".pypirc", "id_rsa",
                    ".netrc", "credentials"):
        assert pattern in source


def test_bpftrace_runner_refuses_without_bpftrace():
    report = check_capabilities()
    if report.details["bpftrace"] and report.details["privileged"]:
        pytest.skip("bpftrace available here; refusal path not exercised")
    runner = BpftraceRunner(JobEventCorrelator())
    with pytest.raises(EbpfUnavailable):
        runner.start([12345])
