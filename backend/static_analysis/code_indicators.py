"""Detect suspicious indicators that are NEW in N: URLs/IPs, env access, obfuscation, exec."""
import re

URL_RE = re.compile(r"https?://[^\s'\"]+")
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
ENV_RE = re.compile(r"os\.environ|process\.env")
EXEC_RE = re.compile(r"\b(eval|exec|child_process|subprocess|base64)\b")


def _scan(files: dict) -> dict:
    out = {"urls": set(), "ips": set(), "env_access": set(), "exec_calls": set()}
    for name, text in files.items():
        out["urls"].update(URL_RE.findall(text))
        out["ips"].update(IP_RE.findall(text))
        if ENV_RE.search(text):
            out["env_access"].add(name)
        if EXEC_RE.search(text):
            out["exec_calls"].add(name)
    return out


def find_indicators(new_files: dict, old_files: dict) -> dict:
    new, old = _scan(new_files), _scan(old_files)
    return {k: sorted(new[k] - old[k]) for k in new}  # only new-in-N
