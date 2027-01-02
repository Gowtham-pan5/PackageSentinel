from __future__ import annotations

import json
from pathlib import Path
from unittest.mock import patch

import numpy as np
import pytest

from packagesentinel.ml.detector import CalibratedMalwareDetector, FEATURE_COLUMNS


def _synthetic_xy():
    rng = np.random.default_rng(7)
    n = 24
    X = rng.normal(0, 1, size=(n, len(FEATURE_COLUMNS)))
    y = np.array([0] * (n // 2) + [1] * (n // 2))
    X[y == 1, 0] += 3.0
    return X, y


def test_train_writes_sha256_sidecar_and_model_card(tmp_path: Path):
    X, y = _synthetic_xy()
    det = CalibratedMalwareDetector()
    det.train_and_validate(X, y, tmp_path)

    model_file = tmp_path / "calibrated_rf_v1.joblib"
    sidecar = tmp_path / "calibrated_rf_v1.joblib.sha256"
    card = json.loads((tmp_path / "model_card.json").read_text())

    assert sidecar.exists()
    digest = sidecar.read_text().strip().split()[0]
    assert len(digest) == 64
    assert card["artifact_sha256"] == digest

    loaded = CalibratedMalwareDetector(model_file)
    pred = loaded.predict({FEATURE_COLUMNS[0]: 3.0})
    assert 0.0 <= pred.calibrated_probability <= 1.0


def test_tampered_artifact_rejected_before_unpickle(tmp_path: Path):
    X, y = _synthetic_xy()
    det = CalibratedMalwareDetector()
    det.train_and_validate(X, y, tmp_path)
    model_file = tmp_path / "calibrated_rf_v1.joblib"

    # Tamper with artifact bytes
    model_file.write_bytes(model_file.read_bytes() + b"\x00tamper")

    with patch("packagesentinel.ml.detector.joblib.load") as mock_load:
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            CalibratedMalwareDetector().load(model_file)
        mock_load.assert_not_called()


def test_wrong_explicit_sha256_rejected_before_unpickle(tmp_path: Path):
    X, y = _synthetic_xy()
    det = CalibratedMalwareDetector()
    det.train_and_validate(X, y, tmp_path)
    model_file = tmp_path / "calibrated_rf_v1.joblib"

    with patch("packagesentinel.ml.detector.joblib.load") as mock_load:
        with pytest.raises(ValueError, match="SHA-256 mismatch"):
            CalibratedMalwareDetector().load(model_file, expected_sha256="0" * 64)
        mock_load.assert_not_called()


def test_empty_sidecar_rejected_before_unpickle(tmp_path: Path):
    X, y = _synthetic_xy()
    det = CalibratedMalwareDetector()
    det.train_and_validate(X, y, tmp_path)
    model_file = tmp_path / "calibrated_rf_v1.joblib"
    (tmp_path / "calibrated_rf_v1.joblib.sha256").write_text("   \n")

    with patch("packagesentinel.ml.detector.joblib.load") as mock_load:
        with pytest.raises(ValueError, match="Empty SHA-256 sidecar"):
            CalibratedMalwareDetector().load(model_file)
        mock_load.assert_not_called()
