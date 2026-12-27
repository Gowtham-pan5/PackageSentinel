from __future__ import annotations

from packagesentinel.models import Finding


def compare_findings(previous: list[Finding], candidate: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Return candidate findings that appear new, plus findings that persist/change."""
    previous_signatures = {
        (f.rule_id, f.file_path, (f.code_snippet or "").strip()) for f in previous
    }
    introduced: list[Finding] = []
    persistent: list[Finding] = []
    for finding in candidate:
        sig = (finding.rule_id, finding.file_path, (finding.code_snippet or "").strip())
        finding.introduced_in_candidate = sig not in previous_signatures
        (introduced if finding.introduced_in_candidate else persistent).append(finding)
    return introduced, persistent


def dependency_diff(previous: dict[str, str] | None, candidate: dict[str, str] | None) -> dict:
    previous = previous or {}
    candidate = candidate or {}
    added = {name: candidate[name] for name in sorted(candidate.keys() - previous.keys())}
    removed = {name: previous[name] for name in sorted(previous.keys() - candidate.keys())}
    changed = {
        name: {"previous": previous[name], "candidate": candidate[name]}
        for name in sorted(previous.keys() & candidate.keys())
        if previous[name] != candidate[name]
    }
    return {"added": added, "removed": removed, "changed": changed,
            "previous_count": len(previous), "candidate_count": len(candidate),
            "coverage": "direct-metadata-only"}
