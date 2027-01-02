"""Import DySec package labels without fabricating PackageSentinel features.

DySec publishes PyPI package labels and separate trace/model artifacts. A
package label is not a 36-feature row. This module therefore imports labels
as provenance-bearing metadata and only attaches them to independently
extracted PackageSentinel feature rows when a package/version match exists.
It deliberately does not load DySec pickle/joblib model files.
"""
from __future__ import annotations

import csv
import json
import re
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence


DYSEC_REPOSITORY = "https://github.com/tanzirmehedi/DySec"
DYSEC_PAPER = "https://arxiv.org/abs/2503.00324"


def normalize_package_name(value: Any) -> str:
    """Normalize PyPI names using PEP 503-compatible separators."""
    name = str(value or "").strip().lower()
    if not name:
        raise ValueError("package name is required")
    return re.sub(r"[-_.]+", "-", name)


def normalize_label(value: Any) -> int:
    """Return 0=benign or 1=malicious; reject unknown labels."""
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, (int, float)) and value in (0, 1):
        return int(value)
    label = str(value or "").strip().lower()
    if label in {"1", "malicious", "malware", "malicious package", "bad"}:
        return 1
    if label in {"0", "benign", "good", "clean"}:
        return 0
    raise ValueError(f"unrecognized label: {value!r}")


@dataclass(frozen=True)
class DySecLabel:
    package: str
    label: int
    version: str = ""
    ecosystem: str = "pypi"
    source: str = "dysec"
    source_url: str = DYSEC_REPOSITORY
    license: str = "MIT"
    notes: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def _first(row: Mapping[str, Any], names: Sequence[str], default: Any = None) -> Any:
    def key(value: Any) -> str:
        return re.sub(r"[^a-z0-9]", "", str(value).strip().lower())

    lowered = {key(k): v for k, v in row.items()}
    for name in names:
        candidate = lowered.get(key(name))
        if candidate not in (None, ""):
            return candidate
    return default


def parse_dysec_label_rows(rows: Iterable[Mapping[str, Any]]) -> list[DySecLabel]:
    """Parse reviewed CSV/JSON rows exported from the DySec package workbook.

    Column names are matched conservatively. Unknown labels and missing package
    names fail loudly; rows are never silently assigned a benign label.
    """
    parsed: list[DySecLabel] = []
    seen: dict[tuple[str, str], int] = {}
    for index, row in enumerate(rows, start=1):
        package_raw = _first(row, ("package", "package_name", "name", "project"))
        if package_raw is None:
            raise ValueError(f"row {index}: missing package/name column")
        label_raw = _first(row, ("label", "class", "category", "is_malicious"))
        if label_raw is None:
            raise ValueError(f"row {index}: missing label/class column")
        package = normalize_package_name(package_raw)
        label = normalize_label(label_raw)
        version = str(_first(row, ("version", "release", "package_version"), "")).strip()
        ecosystem = str(_first(row, ("ecosystem", "registry"), "pypi")).strip().lower()
        if ecosystem not in {"pypi", "python"}:
            raise ValueError(f"row {index}: DySec source is PyPI-only; got ecosystem={ecosystem!r}")
        key = (package, version)
        previous = seen.get(key)
        if previous is not None and previous != label:
            raise ValueError(f"row {index}: conflicting labels for {package!r} version {version!r}")
        seen[key] = label
        parsed.append(DySecLabel(
            package=package,
            label=label,
            version=version,
            ecosystem="pypi",
            notes=str(_first(row, ("notes", "comment", "reason"), "")).strip(),
        ))
    return parsed


def load_dysec_labels(path: str | Path) -> list[DySecLabel]:
    """Load a CSV or JSON export; XLSX should first be reviewed/exported to CSV."""
    path = Path(path)
    suffix = path.suffix.lower()
    if suffix == ".csv":
        with path.open("r", newline="", encoding="utf-8-sig") as handle:
            rows = list(csv.DictReader(handle))
    elif suffix == ".json":
        payload = json.loads(path.read_text(encoding="utf-8"))
        rows = payload.get("rows", payload) if isinstance(payload, dict) else payload
        if not isinstance(rows, list):
            raise ValueError("JSON input must be a list or an object containing 'rows'")
    else:
        raise ValueError("Supported input formats are .csv and .json; export reviewed XLSX to CSV first")
    if not rows:
        raise ValueError("input contains no label rows")
    return parse_dysec_label_rows(rows)


def write_dysec_manifest(labels: Sequence[DySecLabel], output: str | Path) -> Path:
    """Write a normalized JSON manifest with provenance, not model features."""
    output = Path(output)
    output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "dataset": "DySec package labels",
        "source_repository": DYSEC_REPOSITORY,
        "paper": DYSEC_PAPER,
        "notice": (
            "Labels only. This manifest is not a behavioral feature matrix and "
            "must not be used to train a feature model until joined with "
            "independently extracted, package-matched features."
        ),
        "rows": [row.to_dict() for row in labels],
    }
    output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    return output


def attach_labels_to_feature_rows(
    feature_rows: Iterable[Mapping[str, Any]],
    labels: Sequence[DySecLabel],
) -> list[dict[str, Any]]:
    """Join labels to real feature rows by normalized package and optional version.

    Feature rows with no label are omitted. If the feature row has no version,
    a package-level label is accepted only when exactly one label exists for
    that package. No missing behavioral feature is replaced with zero.
    """
    by_key: dict[tuple[str, str], DySecLabel] = {}
    by_package: dict[str, list[DySecLabel]] = {}
    for label in labels:
        by_key[(label.package, label.version)] = label
        by_package.setdefault(label.package, []).append(label)

    joined: list[dict[str, Any]] = []
    for row in feature_rows:
        package = normalize_package_name(_first(row, ("package", "package_name", "name")))
        version = str(_first(row, ("version", "release", "package_version"), "")).strip()
        matched: DySecLabel | None = by_key.get((package, version))
        if matched is None and not version:
            candidates = by_package.get(package, [])
            if len(candidates) == 1:
                matched = candidates[0]
        if matched is None:
            continue
        label = matched
        result = dict(row)
        result["package"] = package
        result["label"] = label.label
        result["label_source"] = label.source
        result["label_source_url"] = label.source_url
        result["label_license"] = label.license
        result["ecosystem"] = "pypi"
        joined.append(result)
    return joined
