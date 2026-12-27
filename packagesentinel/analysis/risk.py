from __future__ import annotations

from packagesentinel.models import Finding

SEVERITY_WEIGHTS = {"critical": 25, "high": 16, "medium": 9, "low": 3, "info": 1}


def calculate_risk(findings: list[Finding], runtime: dict, completeness: dict) -> dict:
    # A capped heuristic score for triage, not a trained or calibrated probability.
    score = min(100, sum(max(f.score, SEVERITY_WEIGHTS.get(f.severity, 1)) for f in findings))
    runtime_new = runtime.get("new_event_counts") or {}
    if runtime_new.get("EXECVE", 0) > 0:
        score = min(100, score + 6)
    if runtime_new.get("CONNECT", 0) > 0:
        score = min(100, score + 5)
    if runtime_new.get("UNLINKAT", 0) > 0:
        score = min(100, score + 6)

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
            "score_type": "heuristic triage score; not a probability"}
