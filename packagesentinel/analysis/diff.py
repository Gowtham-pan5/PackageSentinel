from __future__ import annotations

import re

from packagesentinel.models import Finding

try:
    from packaging.utils import canonicalize_name
except Exception:  # pragma: no cover - packaging is a hard dependency
    def canonicalize_name(name: str, *, validate: bool = False) -> str:  # type: ignore[misc]
        return re.sub(r"[-_.]+", "-", name).lower()


def _signature(finding: Finding) -> tuple:
    return (
        finding.rule_id,
        finding.file_path.replace("\\", "/"),
        " ".join((finding.code_snippet or "").split()),
    )


# Combination detection. A single generic API call (one subprocess, one
# fetch) is weak evidence and must never read as confirmed malice; the
# classic supply-chain payload shapes are combinations introduced in the
# same release: steal-then-send, decode-then-execute, hook-then-act.
# Combos fire only when BOTH halves are introduced in the candidate, so
# long-standing legitimate behaviour (an API client that has always read
# ~/.netrc and made requests) does not suddenly escalate.
_EXEC_RULES = {"PS-PY-EXEC", "PS-PY-SUBPROCESS", "PS-PY-PICKLE", "PS-NODE-CHILD"}
_COMBOS = [
    {
        "id": "PS-COMBO-CREDENTIAL-EXFIL",
        "title": "Credential access combined with outbound network (introduced)",
        "severity": "critical", "score": 24,
        "left": {"PS-CREDENTIAL-PATH"},
        "right": {"PS-NETWORK"},
        "description": "This release newly references credential/secret locations AND newly makes outbound network calls: the steal-then-send shape of a supply-chain payload. This is suspicious combination evidence, not proof of exfiltration; inspect the data flow between the component findings.",
    },
    {
        "id": "PS-COMBO-OBFUSCATED-EXEC",
        "title": "Encoded payload decoding combined with execution (introduced)",
        "severity": "critical", "score": 22,
        "left": {"PS-OBFUSCATION"},
        "right": _EXEC_RULES,
        "description": "This release newly decodes encoded data AND newly executes code/commands: the decode-then-execute shape used to hide payloads from inspection. Suspicious combination evidence, not proof; inspect what is decoded and where it flows.",
    },
    {
        "id": "PS-COMBO-INSTALL-HOOK",
        "title": "Install hook combined with execution/network/credential access (introduced)",
        "severity": "high", "score": 18,
        "left": {"PS-NPM-LIFECYCLE", "PS-PY-LIFECYCLE"},
        "right": _EXEC_RULES | {"PS-NETWORK", "PS-CREDENTIAL-PATH"},
        "description": "This release newly adds an install/build-time hook together with execution, network or credential-access behaviour, so the risky behaviour runs automatically at install time. Suspicious combination evidence, not proof; review the hook and the component findings.",
    },
]


def _combo_finding(spec: dict, left: Finding, right: Finding) -> Finding:
    def ref(f: Finding) -> str:
        loc = f"{f.file_path}:{f.line_number}" if f.line_number else f.file_path
        return f"{f.rule_id} at {loc}"
    return Finding(
        rule_id=spec["id"], title=spec["title"], severity=spec["severity"],
        confidence="medium",
        description=spec["description"]
        + f" Components: {ref(left)}; {ref(right)}.",
        potential_impact="If the component behaviours are connected, installation or use of this release could compromise developer/CI credentials or execute attacker code.",
        file_path=left.file_path, line_number=left.line_number,
        code_snippet=f"{left.code_snippet}  +  {right.code_snippet}"[:260],
        introduced_in_candidate=True, source="static", score=spec["score"],
    )


def detect_combinations(introduced: list[Finding]) -> list[Finding]:
    """Return combination findings for introduced component pairs."""
    combos: list[Finding] = []
    for spec in _COMBOS:
        left_rules: tuple[str, ...] = spec["left"]  # type: ignore[assignment]
        right_rules: tuple[str, ...] = spec["right"]  # type: ignore[assignment]
        left = next((f for f in introduced if f.rule_id in left_rules), None)
        right = next((f for f in introduced
                      if f.rule_id in right_rules and f is not left), None)
        if left is not None and right is not None:
            combos.append(_combo_finding(spec, left, right))
    return combos


def compare_findings(previous: list[Finding], candidate: list[Finding]) -> tuple[list[Finding], list[Finding]]:
    """Return candidate findings that appear new, plus findings that persist/change.

    Introduced findings also gain PS-COMBO-* combination findings (see
    detect_combinations); persistent behaviour never triggers a combo.
    """
    previous_signatures = {_signature(f) for f in previous}
    introduced: list[Finding] = []
    persistent: list[Finding] = []
    for finding in candidate:
        finding.introduced_in_candidate = _signature(finding) not in previous_signatures
        (introduced if finding.introduced_in_candidate else persistent).append(finding)
    introduced.extend(detect_combinations(introduced))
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
