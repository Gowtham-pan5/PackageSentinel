"""Calibrated Random Forest detector with explicit missing-value handling.

Honesty boundary: this module is only as good as its training data. A model
trained on synthetic fixtures (see ``dataset.py``) produces
synthetic-fixture metrics, not real-world detection accuracy. The saved
artifact carries a model card stating what it was trained on.
"""
from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import hmac
import json
import math
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional
import joblib
import numpy as np
from sklearn.calibration import CalibratedClassifierCV
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import brier_score_loss, precision_recall_fscore_support, roc_auc_score
from sklearn.model_selection import StratifiedKFold

FEATURE_COLUMNS = [
    "setup_py_exec_calls",
    "obfuscated_base64_blobs",
    "outbound_connect_attempts",
    "sensitive_file_reads",       # e.g., ~/.ssh, ~/.aws, /etc/passwd
    "spawned_shell_count",
    "entropy_max_file",
    "transitive_dep_count",
    "package_age_days",
    "maintainer_package_count",
    "install_script_line_count",
]

ARTIFACT_FORMAT_VERSION = 2


@dataclass
class PredictionResult:
    calibrated_probability: float
    confidence_interval_low: float
    confidence_interval_high: float
    top_contributing_features: Dict[str, float]
    missing_features: List[str] = field(default_factory=list)
    imputed_features: List[str] = field(default_factory=list)



def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _is_missing(value: Any) -> bool:
    return value is None or (isinstance(value, float) and math.isnan(value))


class CalibratedMalwareDetector:
    """Random Forest + probability calibration + median imputation.

    Missing features (absent key, ``None`` or NaN) are imputed with the
    per-feature training medians stored in the artifact, never with zeros:
    zero is a suspicious value for e.g. ``package_age_days``. If *every*
    feature is missing there is no evidence at all, so ``predict`` returns
    the training prior with a wide interval instead of a spurious score.
    """

    def __init__(self, model_path: Optional[Path] = None) -> None:
        self.model_path = model_path
        self.model: Optional[CalibratedClassifierCV] = None
        self.feature_columns: List[str] = list(FEATURE_COLUMNS)
        self.medians: Dict[str, float] = {}
        self.scales: Dict[str, float] = {}
        self.prior: float = 0.5
        self.calibration_method: Optional[str] = None
        self.model_card: Dict[str, Any] = {}
        if model_path and Path(model_path).exists():
            self.load(Path(model_path))

    # -- vectorisation -----------------------------------------------------
    @staticmethod
    def vectorize(
        features: Mapping[str, Any],
        medians: Optional[Mapping[str, float]] = None,
    ) -> np.ndarray:
        """Feature dict -> row vector. Missing entries become the supplied
        median, or NaN when no medians are given (never a silent zero)."""
        row = []
        for col in FEATURE_COLUMNS:
            value = features.get(col)
            if value is None or (isinstance(value, float) and math.isnan(value)):
                row.append(float(medians[col]) if medians and col in medians else np.nan)
            else:
                row.append(float(value))
        return np.array([row], dtype=np.float64)

    @staticmethod
    def _impute(X: np.ndarray, medians: np.ndarray) -> np.ndarray:
        X = np.asarray(X, dtype=np.float64).copy()
        idx = np.where(np.isnan(X))
        if idx[0].size:
            X[idx] = np.take(medians, idx[1])
        return X

    # -- training ----------------------------------------------------------
    def train_and_validate(
        self,
        X: np.ndarray,
        y: np.ndarray,
        output_dir: Path,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, float]:
        X = np.asarray(X, dtype=np.float64)
        y = np.asarray(y).astype(int)
        if X.ndim != 2 or X.shape[1] != len(FEATURE_COLUMNS):
            raise ValueError(f"X must have shape (n, {len(FEATURE_COLUMNS)})")
        if len(y) != len(X) or len(np.unique(y)) < 2:
            raise ValueError("Training requires matching X/y with both classes present")
        min_class = int(min(np.sum(y == 0), np.sum(y == 1)))
        if min_class < 2:
            raise ValueError("Training requires at least 2 samples per class")

        output_dir = Path(output_dir)
        output_dir.mkdir(parents=True, exist_ok=True)

        # Imputation statistics from the training data itself.
        with np.errstate(all="ignore"):
            medians = np.nanmedian(X, axis=0)
            q75, q25 = np.nanpercentile(X, [75, 25], axis=0)
        medians = np.where(np.isnan(medians), 0.0, medians)
        scales = q75 - q25
        scales = np.where((scales <= 0) | np.isnan(scales), 1.0, scales)
        self.medians = {c: float(m) for c, m in zip(FEATURE_COLUMNS, medians)}
        self.scales = {c: float(s) for c, s in zip(FEATURE_COLUMNS, scales)}
        self.prior = float(np.mean(y))
        X_imp = self._impute(X, medians)

        # Isotonic calibration needs a reasonable sample count; fall back to
        # sigmoid (Platt) for small datasets.
        method = "isotonic" if len(y) >= 200 and min_class >= 50 else "sigmoid"
        self.calibration_method = method

        def make_clf(inner_cv: int) -> CalibratedClassifierCV:
            base = RandomForestClassifier(
                n_estimators=200 if len(y) >= 200 else 100,
                max_depth=14,
                min_samples_leaf=2,
                class_weight="balanced_subsample",
                random_state=42,
                n_jobs=-1,
            )
            return CalibratedClassifierCV(estimator=base, method=method, cv=inner_cv)

        outer_splits = min(5, min_class)
        cv = StratifiedKFold(n_splits=outer_splits, shuffle=True, random_state=42)
        oof_probs = np.zeros(len(y), dtype=np.float64)
        for train_idx, val_idx in cv.split(X_imp, y):
            fold_min_class = int(min(np.sum(y[train_idx] == 0), np.sum(y[train_idx] == 1)))
            fold_clf = make_clf(inner_cv=min(3, fold_min_class))
            fold_clf.fit(X_imp[train_idx], y[train_idx])
            oof_probs[val_idx] = fold_clf.predict_proba(X_imp[val_idx])[:, 1]

        preds = (oof_probs >= 0.65).astype(int)
        precision, recall, f1, _ = precision_recall_fscore_support(
            y, preds, average="binary", zero_division=0
        )
        metrics = {
            "roc_auc": float(roc_auc_score(y, oof_probs)),
            "brier_score": float(brier_score_loss(y, oof_probs)),
            "precision_at_0_65": float(precision),
            "recall_at_0_65": float(recall),
            "f1_at_0_65": float(f1),
        }

        self.model = make_clf(inner_cv=min(5, min_class))
        self.model.fit(X_imp, y)

        self.model_card = {
            "artifact_format_version": ARTIFACT_FORMAT_VERSION,
            "feature_columns": list(FEATURE_COLUMNS),
            "calibration_method": method,
            "training_prior": self.prior,
            "n_training_samples": int(len(y)),
            "class_balance": {"benign": int(np.sum(y == 0)), "malicious": int(np.sum(y == 1))},
            "training_data_label": (metadata or {}).get(
                "training_data_label",
                "unspecified - NOT validated on real malware",
            ),
            "metrics_scope": (metadata or {}).get(
                "metrics_scope",
                "cross-validation on the supplied training data only; "
                "not a claim of real-world detection accuracy",
            ),
            "oof_metrics": metrics,
            **{k: v for k, v in (metadata or {}).items()
               if k not in ("training_data_label", "metrics_scope")},
        }

        artifact = {
            "format_version": ARTIFACT_FORMAT_VERSION,
            "feature_columns": list(FEATURE_COLUMNS),
            "medians": self.medians,
            "scales": self.scales,
            "prior": self.prior,
            "calibration_method": method,
            "model": self.model,
            "model_card": self.model_card,
        }
        model_file = output_dir / "calibrated_rf_v1.joblib"
        joblib.dump(artifact, model_file)
        digest = _sha256_file(model_file)
        (output_dir / "calibrated_rf_v1.joblib.sha256").write_text(f"{digest}  {model_file.name}\n")
        self.model_card["artifact_sha256"] = digest
        (output_dir / "validation_metrics.json").write_text(json.dumps(metrics, indent=2))
        (output_dir / "model_card.json").write_text(json.dumps(self.model_card, indent=2, default=str))
        return metrics

    def load(
        self,
        model_path: Path,
        expected_sha256: Optional[str] = None,
        verify_sidecar: bool = True,
    ) -> None:
        """Load an artifact after optional SHA-256 integrity verification.
        Only load joblib files from trusted sources: unpickling is code execution."""
        model_path = Path(model_path)
        expected = expected_sha256.strip().lower() if expected_sha256 else None
        if expected is None and verify_sidecar:
            sidecar = model_path.with_name(model_path.name + ".sha256")
            if sidecar.exists():
                first = sidecar.read_text(encoding="utf-8").strip().split()
                if not first:
                    raise ValueError(f"Empty SHA-256 sidecar file: {sidecar}; refusing to load")
                expected = first[0].lower()
        if expected is not None:
            actual = _sha256_file(model_path).lower()
            if not hmac.compare_digest(actual, expected):
                raise ValueError(
                    f"Model artifact SHA-256 mismatch for {model_path.name}: "
                    f"expected {expected}, got {actual}; refusing to unpickle"
                )
        artifact = joblib.load(model_path)
        if isinstance(artifact, dict) and "model" in artifact:
            columns = artifact.get("feature_columns")
            if columns != FEATURE_COLUMNS:
                raise ValueError(
                    f"Model artifact feature columns {columns!r} do not match "
                    f"expected {FEATURE_COLUMNS!r}; refusing to load"
                )
            self.model = artifact["model"]
            self.medians = dict(artifact.get("medians") or {})
            self.scales = dict(artifact.get("scales") or {})
            self.prior = float(artifact.get("prior", 0.5))
            self.calibration_method = artifact.get("calibration_method")
            self.model_card = dict(artifact.get("model_card") or {})
        else:
            # Legacy bare-model artifact: no medians/prior were stored.
            self.model = artifact
            self.medians = {}
            self.scales = {}
            self.prior = 0.5
            self.model_card = {"training_data_label": "legacy artifact, provenance unknown"}

    # -- prediction --------------------------------------------------------
    def predict(self, features: Mapping[str, Any]) -> PredictionResult:
        if self.model is None:
            raise RuntimeError("CalibratedMalwareDetector model is not loaded or trained.")

        missing = [c for c in FEATURE_COLUMNS if _is_missing(features.get(c))]
        if len(missing) == len(FEATURE_COLUMNS):
            # No evidence at all: report the prior, not an artifact of
            # imputed medians or suspicious zeros.
            return PredictionResult(
                calibrated_probability=round(self.prior, 4),
                confidence_interval_low=0.0,
                confidence_interval_high=1.0,
                top_contributing_features={},
                missing_features=missing,
                imputed_features=[],
            )

        vec = self.vectorize(features, medians=self.medians)
        if np.isnan(vec).any():  # legacy artifact without medians
            vec = np.where(np.isnan(vec), 0.0, vec)
        calibrated_prob = float(self.model.predict_proba(vec)[0, 1])

        fold_probs = [float(cc.predict_proba(vec)[0, 1]) for cc in self.model.calibrated_classifiers_]
        std = float(np.std(fold_probs)) if fold_probs else 0.0

        importances = np.mean(
            [cc.estimator.feature_importances_ for cc in self.model.calibrated_classifiers_],
            axis=0,
        )
        # Normalised contribution: importance weighted by how far the value
        # sits from its training median, in IQR units. Raw values would let
        # large-scale features (package_age_days) dominate every explanation.
        contributions = {}
        for i, col in enumerate(FEATURE_COLUMNS):
            if col in missing:
                continue
            median = self.medians.get(col, 0.0)
            scale = self.scales.get(col, 1.0) or 1.0
            contributions[col] = float(importances[i] * (vec[0, i] - median) / scale)
        ranked = sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True)[:4]

        return PredictionResult(
            calibrated_probability=round(calibrated_prob, 4),
            confidence_interval_low=round(max(0.0, calibrated_prob - 1.96 * std), 4),
            confidence_interval_high=round(min(1.0, calibrated_prob + 1.96 * std), 4),
            top_contributing_features={k: round(v, 4) for k, v in ranked},
            missing_features=missing,
            imputed_features=list(missing),
        )
