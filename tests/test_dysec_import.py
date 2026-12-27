from __future__ import annotations

import json

import pytest

from packagesentinel.ml.dysec_import import (
    attach_labels_to_feature_rows,
    load_dysec_labels,
    parse_dysec_label_rows,
    write_dysec_manifest,
)


def test_parse_dysec_labels_normalizes_names_and_labels():
    rows = [
        {"Package Name": "Foo_Bar", "Class": "malicious"},
        {"name": "requests", "label": "benign"},
    ]
    labels = parse_dysec_label_rows(rows)
    assert [(x.package, x.label) for x in labels] == [("foo-bar", 1), ("requests", 0)]


def test_unknown_label_is_rejected_not_assumed_benign():
    with pytest.raises(ValueError, match="unrecognized label"):
        parse_dysec_label_rows([{"package": "example", "label": "unknown"}])


def test_conflicting_duplicate_labels_are_rejected():
    with pytest.raises(ValueError, match="conflicting labels"):
        parse_dysec_label_rows([
            {"package": "demo", "label": "benign"},
            {"package": "demo", "label": "malicious"},
        ])


def test_dysec_source_is_pypi_only():
    with pytest.raises(ValueError, match="PyPI-only"):
        parse_dysec_label_rows([
            {"package": "demo", "label": "malicious", "ecosystem": "npm"}
        ])


def test_join_requires_matching_package_and_version():
    labels = parse_dysec_label_rows([
        {"package": "demo", "version": "1.0", "label": "malicious"},
        {"package": "demo", "version": "2.0", "label": "benign"},
    ])
    rows = [
        {"package": "Demo", "version": "1.0", "features": {"network": 2}},
        {"package": "demo", "version": "3.0", "features": {"network": 0}},
    ]
    joined = attach_labels_to_feature_rows(rows, labels)
    assert len(joined) == 1
    assert joined[0]["label"] == 1
    assert joined[0]["features"] == {"network": 2}


def test_manifest_preserves_provenance_and_label_only_notice(tmp_path):
    labels = parse_dysec_label_rows([{"package": "demo", "label": "malicious"}])
    target = write_dysec_manifest(labels, tmp_path / "dysec.json")
    data = json.loads(target.read_text())
    assert data["rows"][0]["source_url"].startswith("https://github.com/")
    assert "not a behavioral feature matrix" in data["notice"]


def test_csv_loader(tmp_path):
    path = tmp_path / "labels.csv"
    path.write_text("package,label\ndemo,malicious\n", encoding="utf-8")
    assert load_dysec_labels(path)[0].label == 1
