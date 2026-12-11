"""Persist evidence items (traces, diffs) for each scan."""
import json
import os
from backend.config import REPORTS_DIR


def save(scan_id: str, payload: dict) -> str:
    os.makedirs(REPORTS_DIR, exist_ok=True)
    path = os.path.join(REPORTS_DIR, f"{scan_id}.json")
    with open(path, "w") as f:
        json.dump(payload, f, indent=2, default=str)
    return path
