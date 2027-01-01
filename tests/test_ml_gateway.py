import hashlib
import json
import math
import os
import tempfile
import time
from pathlib import Path

import numpy as np
import pytest

from packagesentinel.ml.dataset import (
    build_dataset,
    load_rows_csv,
    split_package_disjoint_time_aware,
    synthetic_malicious_fixtures,
    benign_fixture_rows,
    train_demo_model,
)
from packagesentinel.ml.detector import FEATURE_COLUMNS, CalibratedMalwareDetector
from packagesentinel.ml.features import extract_features, extract_features_from_report


# -- feature extraction ----------------------------------------------------

def test_extract_features_from_synthetic_archive_text():
    files = [
        {"path": "setup.py", "text": "import os\nos.system('echo hi')\nexec(payload)\n" + "A" * 60 + "\n"},
        {"path": "pkg/__init__.py", "text": "x = 1\n"},
    ]
    feats = extract_features(files=files, dependency_count=3, metadata={})
    assert list(feats) == FEATURE_COLUMNS
    assert feats["setup_py_exec_calls"] == 2
    assert feats["obfuscated_base64_blobs"] >= 1
    assert feats["install_script_line_count"] == 4
    assert feats["transitive_dep_count"] == 3
    assert feats["entropy_max_file"] is not None and feats["entropy_max_file"] > 0
    # Unknown metadata stays missing, never a suspicious zero.
    assert feats["package_age_days"] is None
    assert feats["maintainer_package_count"] is None
    # No runtime/findings supplied -> runtime features missing.
    assert feats["outbound_connect_attempts"] is None


def test_extract_features_runtime_events_and_metadata():
    events = [
        {"event_type": "connect", "process": "python", "target": "1.2.3.4:443"},
        {"event_type": "openat", "process": "python", "target": "/home/u/.ssh/id_rsa"},
        {"event_type": "execve", "process": "sh", "target": "/bin/sh"},
        {"event_type": "openat", "process": "python", "target": "/tmp/ok.txt"},
    ]
    feats = extract_features(
        runtime_events=events,
        metadata={"first_release_date": "2024-01-01", "reference_date": "2025-01-01",
                  "maintainer_package_count": 12},
    )
    assert feats["outbound_connect_attempts"] == 1
    assert feats["sensitive_file_reads"] == 1
    assert feats["spawned_shell_count"] == 1
    assert feats["package_age_days"] == 366
    assert feats["maintainer_package_count"] == 12


def test_extract_features_from_report():
    report = {
        "findings": [{"rule_id": "PS-NETWORK", "code_snippet": "connect()"}],
        "runtime": {"new_events": [{"event_type": "connect", "process": "py", "target": "x"}]},
        "dependency_changes": {"candidate_count": 7},
    }
    feats = extract_features_from_report(report)
    assert feats["outbound_connect_attempts"] == 1  # runtime, not double-counted
    assert feats["transitive_dep_count"] == 7


# -- detector missing values / contributions --------------------------------

@pytest.fixture(scope="module")
def trained_detector(tmp_path_factory):
    out = tmp_path_factory.mktemp("model")
    result = train_demo_model(out, synthetic_malicious_count=120, benign_fixture_count=120)
    detector = CalibratedMalwareDetector(out / "calibrated_rf_v1.joblib")
    return detector, result, out


def test_all_missing_returns_prior_not_artifact(trained_detector):
    detector, result, _ = trained_detector
    pred = detector.predict({})
    assert pred.calibrated_probability == pytest.approx(detector.prior, abs=0.01)
    assert set(pred.missing_features) == set(FEATURE_COLUMNS)
    assert pred.top_contributing_features == {}


def test_partial_missing_imputed_with_medians(trained_detector):
    detector, _, _ = trained_detector
    pred = detector.predict({"setup_py_exec_calls": 5, "outbound_connect_attempts": 3})
    assert "package_age_days" in pred.imputed_features
    assert 0.0 <= pred.calibrated_probability <= 1.0
    # Contributions are normalised: age (raw scale ~1000) must not dominate
    # merely because of its units, and missing features never contribute.
    assert "package_age_days" not in pred.top_contributing_features
    for value in pred.top_contributing_features.values():
        assert abs(value) < 10


def test_model_card_labels_synthetic_training(trained_detector):
    detector, result, out = trained_detector
    card = json.loads((out / "model_card.json").read_text())
    assert "NOT trained on real malware" in card["training_data_label"]
    assert "synthetic-fixture" in card["metrics_scope"]
    assert card["feature_columns"] == FEATURE_COLUMNS
    assert result["dataset"]["sources"]["synthetic-malicious-fixture"] == 120


def test_detector_rejects_mismatched_artifact(tmp_path):
    import joblib

    bad = tmp_path / "bad.joblib"
    joblib.dump({"model": object(), "feature_columns": ["nope"]}, bad)
    with pytest.raises(ValueError):
        CalibratedMalwareDetector(bad)


def test_small_dataset_uses_sigmoid_fallback(tmp_path):
    rng = np.random.default_rng(0)
    X = np.vstack([rng.normal(0, 1, (12, len(FEATURE_COLUMNS))),
                   rng.normal(3, 1, (12, len(FEATURE_COLUMNS)))])
    y = np.array([0] * 12 + [1] * 12)
    detector = CalibratedMalwareDetector()
    metrics = detector.train_and_validate(X, y, tmp_path)
    assert detector.calibration_method == "sigmoid"
    assert 0.0 <= metrics["roc_auc"] <= 1.0


# -- dataset ----------------------------------------------------------------

def test_split_is_package_disjoint_and_time_aware():
    rows = benign_fixture_rows(40) + synthetic_malicious_fixtures(40)
    train, test = split_package_disjoint_time_aware(rows, test_fraction=0.25)
    train_pkgs = {r.package for r in train}
    test_pkgs = {r.package for r in test}
    assert train_pkgs.isdisjoint(test_pkgs)
    assert max(r.timestamp for r in train) <= max(r.timestamp for r in test)


def test_dataset_balance_report_and_csv_loading(tmp_path):
    ds = build_dataset(synthetic_malicious_count=10, benign_fixture_count=30)
    report = ds.report()
    assert report["benign"] == 30 and report["malicious"] == 10

    csv_path = tmp_path / "rows.csv"
    header = "package,label,timestamp," + ",".join(FEATURE_COLUMNS)
    values = ",".join(["1"] * len(FEATURE_COLUMNS))
    csv_path.write_text(f"{header}\nrealpkg,0,2024-05-01,{values}\n")
    rows = load_rows_csv(csv_path, default_source="supplied-benign")
    assert rows[0].package == "realpkg" and rows[0].label == 0
    assert rows[0].source == "supplied-benign"


# -- gateway ----------------------------------------------------------------

@pytest.fixture()
def gateway(tmp_path, monkeypatch):
    keys = {
        hashlib.sha256(b"key-alpha").hexdigest(): {"tenant_id": "tenant-alpha", "role": "scanner"},
        hashlib.sha256(b"key-beta").hexdigest(): {"tenant_id": "tenant-beta", "role": "scanner"},
        hashlib.sha256(b"key-readonly").hexdigest(): {"tenant_id": "tenant-alpha", "role": "readonly"},
    }
    monkeypatch.setenv("PACKAGESENTINEL_TENANT_KEYS_JSON", json.dumps(keys))
    monkeypatch.setenv("PACKAGESENTINEL_AUDIT_LOG", str(tmp_path / "audit.jsonl"))
    monkeypatch.setenv("PACKAGESENTINEL_JOB_STORE", str(tmp_path / "jobs.json"))
    monkeypatch.delenv("PACKAGESENTINEL_ENABLE_DEMO_KEY", raising=False)
    import importlib

    import packagesentinel.production_gateway as gw

    importlib.reload(gw)

    class FakeEngine:
        def analyze(self, request):
            return {"decision": "REVIEW", "package": request.package,
                    "version": request.version, "run_sandbox": request.run_sandbox}

    gw._engine_factory = lambda: FakeEngine()
    gw._engine_singleton = None
    from fastapi.testclient import TestClient

    return gw, TestClient(gw.app)


def _wait_completed(client, job_id, key):
    for _ in range(100):
        resp = client.get(f"/v1/scans/{job_id}", headers={"X-API-Key": key})
        if resp.json()["status"] in ("completed", "failed"):
            return resp
        time.sleep(0.05)
    raise AssertionError("job did not finish")


def test_gateway_job_lifecycle_and_tenant_isolation(gateway):
    gw, client = gateway
    assert client.get("/health").json()["vm_created"] is False
    assert client.post("/v1/scans", json={"package_spec": "requests==2.32.4"}).status_code == 401

    resp = client.post("/v1/scans", json={"package_spec": "requests==2.32.4"},
                       headers={"X-API-Key": "key-alpha"})
    assert resp.status_code == 202
    body = resp.json()
    assert body["status"] == "queued"
    assert body["sandbox"]["isolation"] == "sandbox-fallback"
    assert body["sandbox"]["vm_created"] is False

    done = _wait_completed(client, body["job_id"], "key-alpha")
    assert done.json()["status"] == "completed"
    assert done.json()["result"]["decision"] == "REVIEW"
    assert done.json()["result"]["run_sandbox"] is False

    # Other tenant: job is invisible (404), list is empty.
    assert client.get(f"/v1/scans/{body['job_id']}",
                      headers={"X-API-Key": "key-beta"}).status_code == 404
    assert client.get("/v1/scans", headers={"X-API-Key": "key-beta"}).json()["jobs"] == []
    own = client.get("/v1/scans", headers={"X-API-Key": "key-alpha"}).json()["jobs"]
    assert [j["job_id"] for j in own] == [body["job_id"]]


def test_gateway_validation_roles_and_npm_spec(gateway):
    gw, client = gateway
    assert client.post("/v1/scans", json={"package_spec": "x", "ecosystem": "maven"},
                       headers={"X-API-Key": "key-alpha"}).status_code == 422
    assert client.post("/v1/scans", json={"package_spec": "bad spec!"},
                       headers={"X-API-Key": "key-alpha"}).status_code == 422
    assert client.post("/v1/scans", json={"package_spec": "requests==2.32.4"},
                       headers={"X-API-Key": "key-readonly"}).status_code == 403
    resp = client.post("/v1/scans",
                       json={"package_spec": "@scope/pkg@1.2.3", "ecosystem": "npm"},
                       headers={"X-API-Key": "key-alpha"})
    assert resp.status_code == 202
    done = _wait_completed(client, resp.json()["job_id"], "key-alpha")
    assert done.json()["package"] == "@scope/pkg"
    assert done.json()["version"] == "1.2.3"


def test_gateway_audit_chain_and_rate_limit(gateway, tmp_path):
    gw, client = gateway
    client.post("/v1/scans", json={"package_spec": "requests==2.32.4"},
                headers={"X-API-Key": "key-alpha"})
    time.sleep(0.2)
    assert gw.TamperEvidentAuditLogger.verify_chain(Path(os.environ["PACKAGESENTINEL_AUDIT_LOG"]))

    limiter = gw.SlidingWindowRateLimiter(max_requests=2, window_seconds=60)
    limiter.check("t")
    limiter.check("t")
    with pytest.raises(Exception) as exc:
        limiter.check("t")
    assert getattr(exc.value, "status_code", None) == 429
