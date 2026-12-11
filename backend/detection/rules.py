"""Weighted rules over static and runtime evidence."""
RULES = [
    ("new_install_hook", 0.30, lambda s, r: bool(s.get("hooks_changed"))),
    ("new_url_or_ip", 0.20, lambda s, r: bool(s["indicators"]["urls"] or s["indicators"]["ips"])),
    ("new_env_access", 0.15, lambda s, r: bool(s["indicators"]["env_access"])),
    ("new_network_activity", 0.25, lambda s, r: bool(r["by_type"].get("network"))),
    ("new_sensitive_file_access", 0.20, lambda s, r: bool(r["by_type"].get("file"))),
]


def evaluate(static: dict, runtime: dict) -> list[dict]:
    return [
        {"rule": name, "weight": w}
        for name, w, fn in RULES if fn(static, runtime)
    ]
