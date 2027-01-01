"""Feature extraction for the ML detector from real scan inputs.

Inputs are the artifacts the rest of PackageSentinel already produces:
archive file text (never executed), static findings, runtime/sandbox
events, dependency counts and registry metadata. Every FEATURE_COLUMNS
entry is returned; anything that cannot be determined is ``None``
(missing), so the detector can impute it with training medians instead
of treating "unknown" as a suspicious zero.
"""
from __future__ import annotations

import math
import re
from collections import Counter
from datetime import date, datetime, timezone
from pathlib import PurePosixPath
from typing import Any, Dict, Iterable, Mapping, Optional

from .detector import FEATURE_COLUMNS

_EXEC_RE = re.compile(
    r"\b(?:exec|eval|compile|__import__|os\.system|os\.popen|subprocess\.(?:Popen|run|call|check_output)"
    r"|child_process|execSync|execFile|spawnSync|spawn)\s*\("
)
_BASE64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
_SENSITIVE_RE = re.compile(
    r"(\.ssh/|\.aws/|\.npmrc|\.pypirc|id_rsa|id_ed25519|\.env\b|credentials|/etc/passwd|keychain)",
    re.I,
)
_SHELL_NAMES = {"sh", "bash", "zsh", "dash", "cmd", "cmd.exe", "powershell", "powershell.exe"}
_INSTALL_BASENAMES = {"setup.py", "install.js", "preinstall.js", "postinstall.js", "install.sh"}


def _file_parts(item: Any) -> tuple[str, str]:
    if isinstance(item, Mapping):
        path = str(item.get("path") or item.get("name") or "")
        text = item.get("text", item.get("content", ""))
    elif isinstance(item, (tuple, list)) and len(item) == 2:
        path, text = str(item[0]), item[1]
    else:  # objects like analysis.archive.SourceFile
        path = str(getattr(item, "path", "") or "")
        text = getattr(item, "text", "")
    if isinstance(text, bytes):
        text = text.decode("utf-8", "replace")
    return path, str(text or "")


def _is_install_script(path: str) -> bool:
    name = PurePosixPath(path.replace("\\", "/")).name.lower()
    return name in _INSTALL_BASENAMES or name.startswith(("preinstall", "postinstall"))


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text.encode("utf-8", "replace"))
    total = sum(counts.values())
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def _event_parts(event: Any) -> tuple[str, str, str]:
    if isinstance(event, Mapping):
        return (
            str(event.get("event_type") or event.get("type") or "").lower(),
            str(event.get("process") or event.get("comm") or ""),
            str(event.get("target") or event.get("path") or ""),
        )
    return (
        str(getattr(event, "event_type", "") or "").lower(),
        str(getattr(event, "process", "") or getattr(event, "comm", "") or ""),
        str(getattr(event, "target", "") or ""),
    )


def _finding_parts(finding: Any) -> tuple[str, str]:
    if isinstance(finding, Mapping):
        return str(finding.get("rule_id") or ""), str(finding.get("code_snippet") or "")
    return str(getattr(finding, "rule_id", "") or ""), str(getattr(finding, "code_snippet", "") or "")


def _parse_date(value: Any) -> Optional[date]:
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    if isinstance(value, str) and value:
        try:
            return datetime.fromisoformat(value.replace("Z", "+00:00")).date()
        except ValueError:
            try:
                return date.fromisoformat(value[:10])
            except ValueError:
                return None
    return None


def extract_features(
    files: Optional[Iterable[Any]] = None,
    findings: Optional[Iterable[Any]] = None,
    runtime_events: Optional[Iterable[Any]] = None,
    dependency_count: Any = None,
    metadata: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Optional[float]]:
    """Build one detector feature row. Unknown values stay ``None``."""
    metadata = dict(metadata or {})
    features: Dict[str, Optional[float]] = {col: None for col in FEATURE_COLUMNS}

    if files is not None:
        exec_calls = 0
        blobs = 0
        install_lines = 0
        max_entropy: Optional[float] = None
        saw_install_script = False
        for item in files:
            path, text = _file_parts(item)
            blobs += len(_BASE64_BLOB_RE.findall(text))
            entropy = shannon_entropy(text)
            max_entropy = entropy if max_entropy is None else max(max_entropy, entropy)
            if _is_install_script(path):
                saw_install_script = True
                exec_calls += len(_EXEC_RE.findall(text))
                install_lines += len(text.splitlines())
        features["setup_py_exec_calls"] = float(exec_calls)
        features["obfuscated_base64_blobs"] = float(blobs)
        features["entropy_max_file"] = float(max_entropy) if max_entropy is not None else None
        # No install script at all is a real observation (0 lines), which is
        # different from "we did not look" (files=None -> missing).
        features["install_script_line_count"] = float(install_lines) if saw_install_script else 0.0

    if runtime_events is not None:
        connects = sensitive = shells = 0
        for event in runtime_events:
            event_type, process, target = _event_parts(event)
            if "connect" in event_type or event_type == "network":
                connects += 1
            if ("open" in event_type or "read" in event_type) and _SENSITIVE_RE.search(target):
                sensitive += 1
            comm = PurePosixPath((process or target).replace("\\", "/")).name.lower()
            if ("exec" in event_type or event_type == "process") and comm in _SHELL_NAMES:
                shells += 1
        features["outbound_connect_attempts"] = float(connects)
        features["sensitive_file_reads"] = float(sensitive)
        features["spawned_shell_count"] = float(shells)
    elif findings is not None:
        # Static-only fallback: count rule hits. These are indicators, not
        # observed runtime behaviour, and are only used when no runtime
        # evidence exists at all (never double-counted with it).
        connects = sensitive = shells = 0
        for finding in findings:
            rule_id, snippet = _finding_parts(finding)
            rule = rule_id.upper()
            if "NETWORK" in rule or "CONNECT" in rule:
                connects += 1
            if "CREDENTIAL" in rule or _SENSITIVE_RE.search(snippet):
                sensitive += 1
            if "SHELL" in rule or "SUBPROCESS" in rule:
                shells += 1
        features["outbound_connect_attempts"] = float(connects)
        features["sensitive_file_reads"] = float(sensitive)
        features["spawned_shell_count"] = float(shells)

    if dependency_count is not None:
        if isinstance(dependency_count, (int, float)):
            features["transitive_dep_count"] = float(dependency_count)
        elif isinstance(dependency_count, Mapping):
            nodes = dependency_count.get("nodes", dependency_count)
            features["transitive_dep_count"] = float(len(nodes))
        else:
            features["transitive_dep_count"] = float(len(list(dependency_count)))

    if metadata.get("package_age_days") is not None:
        features["package_age_days"] = float(metadata["package_age_days"])
    else:
        first_seen = _parse_date(
            metadata.get("first_release_date") or metadata.get("first_seen") or metadata.get("created_at")
        )
        reference = _parse_date(metadata.get("reference_date")) or datetime.now(timezone.utc).date()
        if first_seen is not None:
            features["package_age_days"] = float(max(0, (reference - first_seen).days))

    if metadata.get("maintainer_package_count") is not None:
        features["maintainer_package_count"] = float(metadata["maintainer_package_count"])

    return features


def extract_features_from_report(
    report: Mapping[str, Any],
    files: Optional[Iterable[Any]] = None,
    metadata: Optional[Mapping[str, Any]] = None,
) -> Dict[str, Optional[float]]:
    """Feature row from an AnalysisEngine report dict."""
    runtime = report.get("runtime") or {}
    events = runtime.get("new_events")
    if events is None:
        events = runtime.get("events")
    dep_changes = report.get("dependency_changes") or {}
    dep_count = dep_changes.get("candidate_count")
    return extract_features(
        files=files,
        findings=report.get("findings"),
        runtime_events=events,
        dependency_count=dep_count,
        metadata=metadata,
    )
