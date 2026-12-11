"""Turn static + runtime diffs into a numeric feature vector (see models/feature_schema.json)."""
import json
from backend.config import FEATURE_SCHEMA_PATH


def extract(static: dict, runtime: dict) -> list[float]:
    with open(FEATURE_SCHEMA_PATH) as f:
        schema = json.load(f)["features"]
    values = {
        "hooks_changed": len(static.get("hooks_changed", {})),
        "deps_added": len(static["dependencies"]["added"]),
        "new_urls": len(static["indicators"]["urls"]),
        "new_ips": len(static["indicators"]["ips"]),
        "new_env_access": len(static["indicators"]["env_access"]),
        "new_exec_calls": len(static["indicators"]["exec_calls"]),
        "new_process_events": len(runtime["by_type"].get("process", [])),
        "new_file_events": len(runtime["by_type"].get("file", [])),
        "new_env_events": len(runtime["by_type"].get("env", [])),
        "new_network_events": len(runtime["by_type"].get("network", [])),
    }
    return [float(values.get(name, 0)) for name in schema]
