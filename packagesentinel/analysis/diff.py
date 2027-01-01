from __future__ import annotations

import re

from packagesentinel.models import Finding

try:
    from packaging.utils import canonicalize_name
except Exception:  # pragma: no cover - packaging is a hard dependency
    def canonicalize_name(name: str) -> str:  # type: ignore[no-redef]
        return re.sub(r"[-_.]+", "-", name).lower()


def _signature(finding: Finding) -> tuple:
    return (
        finding.rule_id,
        finding.file_path.replace("\\", "/"),
        " ".join((finding.code_snippet or "").split()),
    )


def compare_findings(previous: list[Finding], candidate: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Return candidate findings that appear new, plus findings that persist/change."""
    previous_signatures = {_signature(f) for f in previous}
    introduced: list[Finding] = []
    persistent: list[Finding] = []
    for finding in candidate:
        finding.introduced_in_candidate = _signature(finding) not in previous_signatures
        (introduced if finding.introduced_in_candidate else persistent).append(finding)
    return introduced, persistent


def _canonical_dependencies(deps: dict | None) -> dict[str, str]:
    """Canonicalize dependency names (-/_/. equivalence) and values.

    Values may be plain specifier strings or richer dicts from the registry
    layer; dicts are flattened to a stable specifier string for diffing.
    """
    result: dict[str, str] = {}
    for name, value in (deps or {}).items():
        canonical = canonicalize_name(str(name).strip())
        if isinstance(value, dict):
            text = str(value.get("specifier") or value.get("version") or "*")
            extras = value.get("extras") or []
            if extras:
                text = f"[{','.join(sorted(extras))}]{text}"
            marker = value.get("marker")
            if marker:
                text = f"{text} ; {marker}"
        else:
            text = " ".join(str(value).split())
        # If the same canonical name appears twice (e.g. charset-normalizer
        # and charset_normalizer), keep a stable combined value.
        if canonical in result and result[canonical] != text:
            result[canonical] = "; ".join(sorted({result[canonical], text}))
        else:
            result.setdefault(canonical, text)
    return result


def dependency_diff(previous: dict | None, candidate: dict | None) -> dict:
    previous_c = _canonical_dependencies(previous)
    candidate_c = _canonical_dependencies(candidate)
    added = {name: candidate_c[name] for name in sorted(candidate_c.keys() - previous_c.keys())}
    removed = {name: previous_c[name] for name in sorted(previous_c.keys() - candidate_c.keys())}
    changed = {
        name: {"previous": previous_c[name], "candidate": candidate_c[name]}
        for name in sorted(previous_c.keys() & candidate_c.keys())
        if previous_c[name] != candidate_c[name]
    }
    return {"added": added, "removed": removed, "changed": changed,
            "previous_count": len(previous_c), "candidate_count": len(candidate_c),
            "coverage": "direct-metadata-only"}
