"""Labelled dataset construction for the ML detector.

Honesty boundary: the malicious side of the demo dataset is *synthetic
fixtures generated in code* (feature patterns, never real malware), and
the benign side is either real package feature rows supplied by the
caller or clearly-labelled benign fixtures. Metrics computed on this
data are synthetic-fixture metrics. They demonstrate that the training
plumbing works; they are not detection accuracy on real packages.
"""
from __future__ import annotations

import csv
import json
import math
from dataclasses import dataclass, field
from datetime import date, timedelta
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np

from .detector import FEATURE_COLUMNS, CalibratedMalwareDetector


@dataclass
class FeatureRow:
    package: str
    label: int  # 0 benign, 1 malicious
    features: Dict[str, Optional[float]]
    version: str = ""
    timestamp: Optional[str] = None  # ISO date, for time-aware splits
    source: str = "supplied"  # e.g. supplied-benign, synthetic-malicious-fixture

    def vector(self) -> List[float]:
        row = []
        for col in FEATURE_COLUMNS:
            value = self.features.get(col)
            row.append(float(value) if value is not None else math.nan)
        return row


@dataclass
class Dataset:
    rows: List[FeatureRow]

    @property
    def X(self) -> np.ndarray:
        return np.array([r.vector() for r in self.rows], dtype=np.float64)

    @property
    def y(self) -> np.ndarray:
        return np.array([r.label for r in self.rows], dtype=int)

    def report(self) -> Dict[str, Any]:
        benign = sum(1 for r in self.rows if r.label == 0)
        malicious = sum(1 for r in self.rows if r.label == 1)
        sources: Dict[str, int] = {}
        for r in self.rows:
            sources[r.source] = sources.get(r.source, 0) + 1
        return {
            "n_rows": len(self.rows),
            "benign": benign,
            "malicious": malicious,
            "malicious_fraction": round(malicious / len(self.rows), 4) if self.rows else 0.0,
            "sources": sources,
            "packages": len({r.package for r in self.rows}),
        }

    def quality_report(self) -> Dict[str, Any]:
        """Detailed data-quality audit: normalized duplicates, conflicting
        labels on the same package/version, and explicit per-feature missingness."""
        by_key: Dict[Tuple[str, str], List[int]] = {}
        for r in self.rows:
            norm = normalize_package_name(r.package)
            by_key.setdefault((norm, r.version), []).append(r.label)
        duplicates = {
            f"{k[0]}@{k[1] or 'unversioned'}": len(v)
            for k, v in by_key.items() if len(v) > 1
        }
        conflicts = sorted(
            f"{k[0]}@{k[1] or 'unversioned'}"
            for k, v in by_key.items() if len(set(v)) > 1
        )
        missing_counts: Dict[str, int] = {}
        for col in FEATURE_COLUMNS:
            missing_counts[col] = sum(1 for r in self.rows if r.features.get(col) is None)
        return {
            **self.report(),
            "unique_package_versions": len(by_key),
            "duplicate_count": sum(c - 1 for c in duplicates.values()),
            "duplicate_keys": sorted(duplicates.keys()),
            "conflicting_label_count": len(conflicts),
            "conflicting_label_keys": conflicts,
            "missing_feature_counts": missing_counts,
        }


def normalize_package_name(name: str) -> str:
    """Normalize package names (PEP 503-style lowercase + separator folding)
    for duplicate and label-conflict detection."""
    import re
    return re.sub(r"[-_.]+", "-", name.strip().lower()).strip("-")


def _coerce_row(raw: Mapping[str, Any], default_source: str) -> FeatureRow:
    features: Dict[str, Optional[float]] = {}
    raw_features = raw.get("features")
    nested: Mapping[str, Any] = raw_features if isinstance(raw_features, Mapping) else {}
    for col in FEATURE_COLUMNS:
        value = nested.get(col, raw.get(col))
        if value is None or value == "":
            features[col] = None
        else:
            features[col] = float(value)
    label_raw = raw.get("label", 0)
    if isinstance(label_raw, str):
        label = 1 if label_raw.strip().lower() in ("1", "malicious", "malware", "bad") else 0
    else:
        label = int(label_raw)
    return FeatureRow(
        package=str(raw.get("package") or raw.get("name") or "unknown"),
        label=label,
        features=features,
        version=str(raw.get("version") or ""),
        timestamp=raw.get("timestamp") or raw.get("date"),
        source=str(raw.get("source") or default_source),
    )


def load_rows_json(path: Path, default_source: str = "supplied") -> List[FeatureRow]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, Mapping):
        data = data.get("rows", [])
    return [_coerce_row(r, default_source) for r in data]


def load_rows_csv(path: Path, default_source: str = "supplied") -> List[FeatureRow]:
    with Path(path).open(newline="", encoding="utf-8") as fh:
        return [_coerce_row(r, default_source) for r in csv.DictReader(fh)]


def load_rows(path: Path, default_source: str = "supplied") -> List[FeatureRow]:
    path = Path(path)
    if path.suffix.lower() == ".csv":
        return load_rows_csv(path, default_source)
    return load_rows_json(path, default_source)


def _fixture_rows(n: int, label: int, seed: int, start: date) -> List[FeatureRow]:
    rng = np.random.default_rng(seed)
    rows: List[FeatureRow] = []
    kind = "malicious" if label else "benign"
    for i in range(n):
        feats: Dict[str, Optional[float]]
        if label:
            feats = {
                "setup_py_exec_calls": float(rng.poisson(3)),
                "obfuscated_base64_blobs": float(rng.poisson(4)),
                "outbound_connect_attempts": float(rng.poisson(3)),
                "sensitive_file_reads": float(rng.poisson(3)),
                "spawned_shell_count": float(rng.poisson(3)),
                "entropy_max_file": float(rng.normal(7.5, 0.5)),
                "transitive_dep_count": float(rng.poisson(5)),
                "package_age_days": float(max(0, rng.normal(100, 80))),
                "maintainer_package_count": float(rng.poisson(2)),
                "install_script_line_count": float(rng.poisson(40)),
            }
        else:
            feats = {
                "setup_py_exec_calls": float(rng.poisson(0.2)),
                "obfuscated_base64_blobs": float(rng.poisson(0.1)),
                "outbound_connect_attempts": float(rng.poisson(0.3)),
                "sensitive_file_reads": float(rng.poisson(0.1)),
                "spawned_shell_count": float(rng.poisson(0.2)),
                "entropy_max_file": float(rng.normal(4.5, 0.5)),
                "transitive_dep_count": float(rng.poisson(5)),
                "package_age_days": float(max(0, rng.normal(1000, 300))),
                "maintainer_package_count": float(rng.poisson(20)),
                "install_script_line_count": float(rng.poisson(5)),
            }
        # Sprinkle missing metadata so imputation is exercised.
        if i % 7 == 0:
            feats["maintainer_package_count"] = None
        if i % 11 == 0:
            feats["package_age_days"] = None
        rows.append(
            FeatureRow(
                package=f"synthetic-{kind}-fixture-{i}",
                label=label,
                features=feats,
                version="0.0.0",
                timestamp=(start + timedelta(days=int(i * 2))).isoformat(),
                source=f"synthetic-{kind}-fixture",
            )
        )
    return rows


def synthetic_malicious_fixtures(n: int = 200, seed: int = 42) -> List[FeatureRow]:
    """Synthetic malicious-like feature patterns. Not real malware."""
    return _fixture_rows(n, 1, seed, date(2025, 1, 1))


def benign_fixture_rows(n: int = 200, seed: int = 43) -> List[FeatureRow]:
    """Synthetic benign-like feature patterns for demo training only."""
    return _fixture_rows(n, 0, seed, date(2025, 1, 1))


def build_dataset(
    benign_rows: Optional[Sequence[FeatureRow]] = None,
    synthetic_malicious_count: int = 200,
    benign_fixture_count: int = 0,
    seed: int = 42,
) -> Dataset:
    rows: List[FeatureRow] = list(benign_rows or [])
    if benign_fixture_count:
        rows.extend(benign_fixture_rows(benign_fixture_count, seed=seed + 1))
    rows.extend(synthetic_malicious_fixtures(synthetic_malicious_count, seed=seed))
    return Dataset(rows=rows)


def _row_date(row: FeatureRow) -> date:
    if row.timestamp:
        try:
            return date.fromisoformat(str(row.timestamp)[:10])
        except ValueError:
            pass
    return date.min


def split_package_disjoint_time_aware(
    rows: Sequence[FeatureRow], test_fraction: float = 0.25
) -> Tuple[List[FeatureRow], List[FeatureRow]]:
    """Split so no package appears on both sides and test packages are the
    most recent ones (by each package's earliest row date)."""
    if not 0 < test_fraction < 1:
        raise ValueError("test_fraction must be between 0 and 1")
    by_package: Dict[str, List[FeatureRow]] = {}
    for row in rows:
        by_package.setdefault(normalize_package_name(row.package), []).append(row)
    packages = sorted(by_package, key=lambda p: (min(_row_date(r) for r in by_package[p]), p))
    if len(packages) < 2:
        raise ValueError("Need at least two distinct packages to split")
    n_test = max(1, int(round(len(packages) * test_fraction)))
    n_test = min(n_test, len(packages) - 1)
    test_packages = set(packages[-n_test:])
    train = [r for p in packages if p not in test_packages for r in by_package[p]]
    test = [r for p in packages if p in test_packages for r in by_package[p]]
    return train, test


def train_demo_model(
    output_dir: Path,
    benign_rows: Optional[Sequence[FeatureRow]] = None,
    synthetic_malicious_count: int = 200,
    benign_fixture_count: int = 200,
    seed: int = 42,
) -> Dict[str, Any]:
    """Train a clearly-labelled demo model and return honest metrics.

    Held-out metrics come from a package-disjoint, time-aware split of the
    fixture/supplied data. They are synthetic-fixture metrics, never a
    claim of real-world detection accuracy.
    """
    output_dir = Path(output_dir)
    dataset = build_dataset(
        benign_rows=benign_rows,
        synthetic_malicious_count=synthetic_malicious_count,
        benign_fixture_count=benign_fixture_count,
        seed=seed,
    )
    train_rows, test_rows = split_package_disjoint_time_aware(dataset.rows)
    train_ds, test_ds = Dataset(train_rows), Dataset(test_rows)

    held_out_metrics: Dict[str, Any] = {}
    if len(set(test_ds.y.tolist())) == 2 and len(set(train_ds.y.tolist())) == 2:
        probe = CalibratedMalwareDetector()
        probe.train_and_validate(
            train_ds.X, train_ds.y, output_dir / "_split_probe",
            metadata={"training_data_label": "split probe (synthetic fixtures)"},
        )
        probs = np.array([
            probe.predict({c: (None if math.isnan(v) else v)
                           for c, v in zip(FEATURE_COLUMNS, row)})
            .calibrated_probability
            for row in test_ds.X
        ])
        from sklearn.metrics import brier_score_loss, precision_recall_fscore_support, roc_auc_score

        preds = (probs >= 0.65).astype(int)
        precision, recall, f1, _ = precision_recall_fscore_support(
            test_ds.y, preds, average="binary", zero_division=0
        )
        held_out_metrics = {
            "roc_auc": float(roc_auc_score(test_ds.y, probs)),
            "brier_score": float(brier_score_loss(test_ds.y, probs)),
            "precision_at_0_65": float(precision),
            "recall_at_0_65": float(recall),
            "f1_at_0_65": float(f1),
            "n_test": int(len(test_rows)),
        }

    detector = CalibratedMalwareDetector()
    oof_metrics = detector.train_and_validate(
        dataset.X,
        dataset.y,
        output_dir,
        metadata={
            "training_data_label": (
                "DEMO model: synthetic malicious-like fixtures + "
                + ("supplied benign rows" if benign_rows else "synthetic benign fixtures")
                + "; NOT trained on real malware"
            ),
            "metrics_scope": (
                "synthetic-fixture metrics only (package-disjoint, time-aware "
                "held-out split); not real-world detection accuracy"
            ),
            "dataset_report": dataset.report(),
            "held_out_synthetic_fixture_metrics": held_out_metrics,
        },
    )
    return {
        "dataset": dataset.report(),
        "oof_metrics": oof_metrics,
        "held_out_synthetic_fixture_metrics": held_out_metrics,
        "model_card": detector.model_card,
        "output_dir": str(output_dir),
    }
