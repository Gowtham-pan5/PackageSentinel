import asyncio
import os
import tempfile
from pathlib import Path

from packaging.requirements import Requirement

from packagesentinel.analyzer.dependency_resolver import (
    ResolutionStatus,
    TransitiveDependencyResolver,
)
from packagesentinel.sandbox.offline_runner import (
    FailureReason,
    OfflineSandboxRunner,
    SandboxExecutionResult,
    ScanVerdict,
    finalize_verdict,
)
from packagesentinel.telemetry.ebpf_correlator import JobEventCorrelator


def test_resolver_select_version_skips_empty_and_prerelease():
    releases = {"1.4.0": [{"filename": "x.whl"}], "1.4.1": [], "1.5.0rc1": [{"filename": "y.whl"}]}
    assert TransitiveDependencyResolver._select_version(releases, Requirement("durabletask==1.4.1")) is None
    assert TransitiveDependencyResolver._select_version(releases, Requirement("durabletask>=1.3")) == "1.4.0"


def test_resolver_rejects_npm_style_spec_without_network():
    result = asyncio.run(TransitiveDependencyResolver().resolve("is-number@7.0.0"))
    assert result.status is ResolutionStatus.INCOMPLETE
    assert result.nodes == {}


def test_finalize_verdict_never_clean_without_model_score():
    ok = SandboxExecutionResult("pkg", "j", "/cg", True, ScanVerdict.INCOMPLETE)
    assert finalize_verdict(ok, "complete", None) is ScanVerdict.INCOMPLETE
    assert finalize_verdict(ok, "complete", 0.1) is ScanVerdict.CLEAN
    assert finalize_verdict(ok, "complete", 0.9) is ScanVerdict.MALICIOUS
    failed = SandboxExecutionResult("pkg", "j", "/cg", False, ScanVerdict.INCOMPLETE)
    assert finalize_verdict(failed, "complete", 0.0) is ScanVerdict.INCOMPLETE


def test_offline_runner_classifies_failures():
    runner = OfflineSandboxRunner(Path("/tmp/wheelhouse"))
    reason, missing = runner._classify_install_failure("No matching distribution found for grpcio>=1.0")
    assert reason is FailureReason.OFFLINE_WHEEL_UNAVAILABLE
    assert missing == ["grpcio>=1.0"]
    reason, _ = runner._classify_install_failure("Failed building wheel for x")
    assert reason is FailureReason.MISSING_BUILD_DEPENDENCY


def test_correlator_attributes_lineage_and_drops_host_noise():
    correlator = JobEventCorrelator()
    with tempfile.TemporaryDirectory() as tmp:
        cgid = correlator.register_job("job1", "durabletask", tmp)
        correlator.ingest_raw_event(1, cgid, 100, 1, "execve", "pip", "/usr/bin/pip")
        correlator.ingest_raw_event(2, cgid, 101, 100, "execve", "sh", "/bin/sh")
        event = correlator.ingest_raw_event(3, cgid, 102, 101, "connect", "curl", "1.2.3.4:443")
        assert event is not None
        assert event.ancestry == ["pip(100)", "sh(101)"]
        assert correlator.ingest_raw_event(4, 999999, 200, 1, "execve", "ls", "/bin/ls") is None
        assert len(correlator.get_events_for_job("job1")) == 3


def test_gateway_requires_key_and_demo_key_is_opt_in():
    os.environ["PACKAGESENTINEL_ENABLE_DEMO_KEY"] = "1"
    os.environ["PACKAGESENTINEL_AUDIT_LOG"] = str(Path(tempfile.mkdtemp()) / "audit.jsonl")
    import importlib

    import packagesentinel.production_gateway as gateway

    importlib.reload(gateway)
    from fastapi.testclient import TestClient

    client = TestClient(gateway.app)
    assert client.post("/v1/scans", json={"package_spec": "durabletask==1.4.0"}).status_code == 401
    assert client.post(
        "/v1/scans",
        json={"package_spec": "durabletask==1.4.0"},
        headers={"X-API-Key": "wrong"},
    ).status_code == 401
    response = client.post(
        "/v1/scans",
        json={"package_spec": "durabletask==1.4.0"},
        headers={"X-API-Key": "ps_live_demo_tenant_a"},
    )
    assert response.status_code == 202
    assert response.json()["status"] == "queued"
