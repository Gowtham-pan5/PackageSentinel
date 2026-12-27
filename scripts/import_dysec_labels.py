#!/usr/bin/env python3
"""Convert a reviewed DySec CSV/JSON label export into a provenance manifest."""
from __future__ import annotations

import argparse
from pathlib import Path

from packagesentinel.ml.dysec_import import load_dysec_labels, write_dysec_manifest


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("input", type=Path, help="reviewed DySec CSV or JSON export")
    parser.add_argument(
        "--output",
        type=Path,
        default=Path("dataset/processed/dysec_labels.json"),
        help="output manifest path (default: dataset/processed/dysec_labels.json)",
    )
    args = parser.parse_args()
    labels = load_dysec_labels(args.input)
    write_dysec_manifest(labels, args.output)
    malicious = sum(row.label == 1 for row in labels)
    benign = len(labels) - malicious
    print(f"Imported {len(labels)} PyPI labels ({malicious} malicious, {benign} benign)")
    print(f"Manifest: {args.output}")
    print("Note: labels are not behavioral feature rows; no model was trained.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
