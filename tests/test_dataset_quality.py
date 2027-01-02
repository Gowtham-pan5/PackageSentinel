from __future__ import annotations

from packagesentinel.ml.dataset import (
    Dataset,
    FeatureRow,
    normalize_package_name,
    split_package_disjoint_time_aware,
)
from packagesentinel.ml.detector import FEATURE_COLUMNS


def _row(pkg: str, version: str, label: int, ts: str, missing_col: str | None = None) -> FeatureRow:
    feats = {c: 1.0 for c in FEATURE_COLUMNS}
    if missing_col:
        feats[missing_col] = None
    return FeatureRow(package=pkg, version=version, label=label, features=feats, timestamp=ts)


def test_normalize_package_name():
    assert normalize_package_name("My_Pkg.Name") == "my-pkg-name"
    assert normalize_package_name("  REQUESTS--security ") == "requests-security"


def test_quality_report_detects_duplicates_conflicts_and_missing():
    ds = Dataset(rows=[
        _row("My_Pkg", "1.0.0", 0, "2026-01-01", missing_col="package_age_days"),
        _row("my-pkg", "1.0.0", 1, "2026-01-02"),
        _row("other", "2.0.0", 0, "2026-02-01", missing_col="maintainer_package_count"),
    ])
    qr = ds.quality_report()
    assert qr["n_rows"] == 3
    assert qr["unique_package_versions"] == 2
    assert qr["duplicate_count"] == 1
    assert qr["duplicate_keys"] == ["my-pkg@1.0.0"]
    assert qr["conflicting_label_count"] == 1
    assert qr["conflicting_label_keys"] == ["my-pkg@1.0.0"]
    assert qr["missing_feature_counts"]["package_age_days"] == 1
    assert qr["missing_feature_counts"]["maintainer_package_count"] == 1


def test_split_prevents_normalized_package_leakage_and_is_time_aware():
    rows = [
        _row("Alpha_Pkg", "1.0.0", 0, "2025-01-01"),
        _row("alpha-pkg", "1.1.0", 0, "2025-06-01"),
        _row("Beta", "1.0.0", 1, "2025-03-01"),
        _row("Gamma", "1.0.0", 0, "2026-01-01"),
        _row("Delta", "1.0.0", 1, "2026-03-01"),
    ]
    train, test = split_package_disjoint_time_aware(rows, test_fraction=0.25)
    train_pkgs = {normalize_package_name(r.package) for r in train}
    test_pkgs = {normalize_package_name(r.package) for r in test}
    assert train_pkgs.isdisjoint(test_pkgs)
    # Alpha variants must never split across train/test
    assert ("alpha-pkg" in train_pkgs) != ("alpha-pkg" in test_pkgs)
    # Most recent package belongs in test
    assert "delta" in test_pkgs
