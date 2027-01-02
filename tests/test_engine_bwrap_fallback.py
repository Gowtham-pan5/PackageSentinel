from __future__ import annotations

import zipfile
from pathlib import Path
from unittest.mock import patch

import pytest

from packagesentinel.analysis.engine import AnalysisEngine
from packagesentinel.sandbox.offline_runner import probe_sandbox_capabilities


def _make_benign_wheel(out_dir: Path, name: str = "fallback_demo", version: str = "0.1.0") -> Path:
    whl = out_dir / f"{name}-{version}-py3-none-any.whl"
    dist_info = f"{name}-{version}.dist-info"
    with zipfile.ZipFile(whl, "w") as zf:
        zf.writestr(f"{name}/__init__.py", "OK = True\n")
        zf.writestr(f"{dist_info}/METADATA", f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n")
        zf.writestr(f"{dist_info}/WHEEL", "Wheel-Version: 1.0\nGenerator: test\nRoot-Is-Purelib: true\nTag: py3-none-any\n")
        zf.writestr(f"{dist_info}/RECORD", "")
    return whl


def test_engine_falls_back_to_bwrap_when_docker_absent(tmp_path: Path):
    caps = probe_sandbox_capabilities()
    if not caps["bwrap_usable"]:
        pytest.skip("bubblewrap unusable on this host")

    engine = AnalysisEngine()
    whl = _make_benign_wheel(tmp_path)
    with patch.object(
        engine.sandbox, "run_install",
        return_value={"status": "not_run", "reason": "Docker CLI is not installed", "ebpf_status": "not_started", "events": []},
    ):
        out = engine._run_sandbox_with_fallback("pypi", whl, tmp_path)

    assert out["status"] == "completed", out
    assert out["backend"] in ("bubblewrap", "bubblewrap+systemd")
    assert out["ebpf_status"] == "unavailable_in_bwrap_fallback"
    assert out["network_mode"] == "none"
    assert out["filesystem_activity"]["created_count"] > 0
    assert out["evidence_completeness"]["missing_telemetry_is_not_safety"] is True
    assert out["evidence_completeness"]["ebpf_telemetry_observed"] is False
    assert "Docker CLI is not installed" in out["fallback_from"]


def test_engine_does_not_fallback_when_primary_runs(tmp_path: Path):
    engine = AnalysisEngine()
    whl = _make_benign_wheel(tmp_path)
    primary = {"status": "completed", "ebpf_status": "completed", "events": []}
    with patch.object(engine.sandbox, "run_install", return_value=primary):
        with patch("packagesentinel.analysis.engine.probe_sandbox_capabilities") as mock_probe:
            out = engine._run_sandbox_with_fallback("pypi", whl, tmp_path)
    assert out is primary
    mock_probe.assert_not_called()


def test_engine_reports_capabilities_when_no_sandbox_available(tmp_path: Path):
    engine = AnalysisEngine()
    whl = _make_benign_wheel(tmp_path)
    fake_caps = {"bwrap_usable": False, "recommended_backend": "unavailable"}
    with patch.object(
        engine.sandbox, "run_install",
        return_value={"status": "not_run", "reason": "Docker missing", "ebpf_status": "not_started", "events": []},
    ):
        with patch("packagesentinel.analysis.engine.probe_sandbox_capabilities", return_value=fake_caps):
            out = engine._run_sandbox_with_fallback("pypi", whl, tmp_path)
    assert out["status"] == "not_run"
    assert out["sandbox_capabilities"] == fake_caps
