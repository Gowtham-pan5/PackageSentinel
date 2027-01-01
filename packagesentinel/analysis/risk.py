from __future__ import annotations

from collections import defaultdict

from packagesentinel.models import Finding

SEVERITY_WEIGHTS = {"critical": 25, "high": 16, "medium": 9, "low": 3, "info": 1}

# Version-aware scoring: what is NEW in the candidate (N vs N-1) is the
# signal; behaviour already present in the predecessor is weak evidence.
# Persistent findings therefore contribute only a small fraction, and each
# rule's contribution is capped so one noisy rule repeated on many lines
# (the old bare-word "credential" rule) cannot saturate the score alone.
PERSISTENT_WEIGHT = 0.10
INTRODUCED_RULE_CAP = 40
PERSISTENT_RULE_CAP = 8


def _finding_weight(finding: Finding) -> float:
    return float(max(finding.score, SEVERITY_WEIGHTS.get(finding.severity, 1)))


def score_findings(findings: list[Finding]) -> tuple[int, dict]:
    """Return (score, per-rule breakdown) with dedupe + caps applied."""
    seen: set[tuple] = set()
    introduced_by_rule: dict[str, float] = defaultdict(float)
    persistent_by_rule: dict[str, float] = defaultdict(float)
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"introduced": 0, "persistent": 0})
    for finding in findings:
        key = (
            finding.rule_id,
            finding.file_path,
            " ".join((finding.code_snippet or "").split()),
            bool(finding.introduced_in_candidate),
        )
        if key in seen:
            continue
        seen.add(key)
        weight = _finding_weight(finding)
        if finding.introduced_in_candidate:
            introduced_by_rule[finding.rule_id] += weight
            counts[finding.rule_id]["introduced"] += 1
        else:
            persistent_by_rule[finding.rule_id] += weight
            counts[finding.rule_id]["persistent"] += 1

    breakdown: dict[str, dict] = {}
    total = 0.0
    for rule_id in sorted(set(introduced_by_rule) | set(persistent_by_rule)):
        introduced = min(INTRODUCED_RULE_CAP, introduced_by_rule.get(rule_id, 0.0))
        persistent = min(
            PERSISTENT_RULE_CAP,
            PERSISTENT_WEIGHT * persistent_by_rule.get(rule_id, 0.0),
        )
        contribution = introduced + persistent
        total += contribution
        breakdown[rule_id] = {
            "introduced_count": counts[rule_id]["introduced"],
            "persistent_count": counts[rule_id]["persistent"],
            "introduced_contribution": round(introduced, 2),
            "persistent_contribution": round(persistent, 2),
            "contribution": round(contribution, 2),
        }
    return min(100, round(total)), breakdown


def calculate_risk(findings: list[Finding], runtime: dict, completeness: dict) -> dict:
    # A capped heuristic score for triage, not a trained or calibrated probability.
    score, breakdown = score_findings(findings)
    runtime_new = runtime.get("new_event_counts") or {}
    runtime_bonus = 0
    if runtime_new.get("EXECVE", 0) > 0:
        runtime_bonus += 6
    if runtime_new.get("CONNECT", 0) > 0:
        runtime_bonus += 5
    if runtime_new.get("UNLINKAT", 0) > 0:
        runtime_bonus += 6
    score = min(100, score + runtime_bonus)

    if score >= 70:
        label = "HIGH"
    elif score >= 35:
        label = "MEDIUM"
    else:
        label = "LOW"

    required = ["candidate_artifact_verified", "previous_artifact_verified", "candidate_sandbox_completed",
                "previous_sandbox_completed", "ebpf_candidate", "ebpf_previous", "dependency_tree_complete",
                "static_archive_inspection_complete"]
    missing = [name for name in required if not completeness.get(name, False)]
    complete = not missing
    if score >= 70:
        decision = "BLOCK"
    elif score >= 35:
        decision = "REVIEW"
    elif complete:
        decision = "ALLOW"
    else:
        # Missing telemetry/dependency coverage must never be treated as evidence of safety.
        decision = "REVIEW"
    return {"risk_score": score, "risk_label": label, "decision": decision,
            "analysis_complete": complete, "missing_evidence": missing,
            "score_breakdown": breakdown, "runtime_bonus": runtime_bonus,
            "score_type": "heuristic triage score; not a probability"}
