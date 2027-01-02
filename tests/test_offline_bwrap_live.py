from __future__ import annotations

import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from packagesentinel.sandbox.offline_runner import (
    OfflineSandboxRunner,
    ScanVerdict,
    probe_sandbox_capabilities,
)


def _make_benign_wheel(out_dir: Path, name: str = "benign_demo", version: str = "0.1.0") -> Path:
    whl = out_dir / f"{name}-{version}-py3-none-any.whl"
    dist_info = f"{name}-{version}.dist-info"
    with zipfile.ZipFile(whl, "w") as zf:
        zf.writestr(f"{name}/__init__.py", "VALUE = 42\n")
        zf.writestr(
            f"{dist_info}/METADATA",
            f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n",
        )
        zf.writestr(
            f"{dist_info}/WHEEL",
            "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n",
        )
        zf.writestr(f"{dist_info}/RECORD", "")
    return whl


def test_probe_sandbox_capabilities_shape():
    caps = probe_sandbox_capabilities()
    for key in (
        "platform", "bwrap_installed", "bwrap_usable",
        "systemd_run_installed", "unshare_installed",
        "docker_installed", "bpftrace_installed", "recommended_backend",
    ):
        assert key in caps


def test_live_bwrap_benign_wheel_install_and_telemetry(tmp_path: Path):
    caps = probe_sandbox_capabilities()
    if not caps["bwrap_usable"]:
        pytest.skip(f"bubblewrap unusable on this host: {caps['bwrap_error']}")

    wheelhouse = tmp_path / "wheelhouse"
    wheelhouse.mkdir()
    whl = _make_benign_wheel(tmp_path)

    runner = OfflineSandboxRunner(wheelhouse_dir=wheelhouse, timeout_sec=30)
    res = runner.run_isolated_install(
        package_wheel_or_sdist=whl,
        job_id="live-benign-001",
        cgroup_name="live-benign-001",
        venv_python=Path(sys.executable),
        ecosystem="pypi",
    )
    assert res.isolation_level in ("bubblewrap", "bubblewrap+systemd"), res.stderr
    assert res.evidence_completeness["network_isolated"] is True
    assert res.evidence_completeness["filesystem_isolated"] is True
    assert res.evidence_completeness["filesystem_diff_observed"] is True
    assert res.evidence_completeness["ebpf_telemetry_observed"] is False
    assert res.evidence_completeness["missing_telemetry_is_not_safety"] is True
    assert "work_filesystem_diff" in res.observed_telemetry
    assert "ebpf_syscalls" in res.unavailable_telemetry
    assert res.duration_seconds >= 0.0
    assert res.target_cleaned is True
    # Install success alone must NEVER be treated as CLEAN.
    assert res.verdict == ScanVerdict.INCOMPLETE
    assert res.install_succeeded is True, f"live bwrap install failed: {res.failure_reason} {res.stderr}"
    assert res.exit_code == 0
    assert res.filesystem_activity["created_count"] > 0
    assert res.filesystem_activity["total_bytes_written"] > 0


def test_live_bwrap_blocks_network_access():
    bwrap = shutil.which("bwrap")
    if not bwrap or not probe_sandbox_capabilities()["bwrap_usable"]:
        pytest.skip("bubblewrap unusable on this host")
    proc = subprocess.run(
        [
            bwrap, "--ro-bind", "/", "/", "--dev", "/dev", "--proc", "/proc",
            "--tmpfs", "/tmp", "--unshare-net", "--",
            sys.executable, "-c",
            "import socket; socket.create_connection(('1.1.1.1', 80), timeout=1)",
        ],
        capture_output=True, text=True, timeout=10, check=False,
    )
    assert proc.returncode != 0, "network connection unexpectedly succeeded inside --unshare-net"
