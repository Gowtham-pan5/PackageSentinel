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
    """Return (score, per-rule breakdown) with dedupe + caps applied.

    The breakdown explains the score: each rule entry lists its
    contributing findings with the points each actually contributed after
    the introduced/persistent caps (allocated proportionally when a cap
    bites), so finding points sum to the rule contribution and rule
    contributions sum to the pre-runtime score (capped at 100).
    """
    seen: set[tuple] = set()
    introduced_by_rule: dict[str, float] = defaultdict(float)
    persistent_by_rule: dict[str, float] = defaultdict(float)
    counts: dict[str, dict[str, int]] = defaultdict(lambda: {"introduced": 0, "persistent": 0})
    kept: list[Finding] = []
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
        kept.append(finding)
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
        raw_introduced = introduced_by_rule.get(rule_id, 0.0)
        raw_persistent = PERSISTENT_WEIGHT * persistent_by_rule.get(rule_id, 0.0)
        introduced = min(INTRODUCED_RULE_CAP, raw_introduced)
        persistent = min(PERSISTENT_RULE_CAP, raw_persistent)
        contribution = introduced + persistent
        total += contribution
        # Allocate capped points back to findings proportionally so the
        # explanation sums exactly to the contribution.
        intro_scale = introduced / raw_introduced if raw_introduced else 0.0
        pers_scale = persistent / raw_persistent if raw_persistent else 0.0
        entries = []
        for finding in kept:
            if finding.rule_id != rule_id:
                continue
            weight = _finding_weight(finding)
            if finding.introduced_in_candidate:
                points = weight * intro_scale
            else:
                points = weight * PERSISTENT_WEIGHT * pers_scale
            entries.append({
                "rule_id": rule_id,
                "severity": finding.severity,
                "confidence": finding.confidence,
                "introduced": bool(finding.introduced_in_candidate),
                "points": round(points, 2),
                "file_path": finding.file_path,
                "line_number": finding.line_number,
            })
        entries.sort(key=lambda e: -float(e["points"]))  # type: ignore[arg-type]
        breakdown[rule_id] = {
            "introduced_count": counts[rule_id]["introduced"],
            "persistent_count": counts[rule_id]["persistent"],
            "introduced_contribution": round(introduced, 2),
            "persistent_contribution": round(persistent, 2),
            "contribution": round(contribution, 2),
            "findings": entries,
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
    # Flat, human-readable explanation: every contributing finding with
    # its points, largest first, plus the runtime bonus. Finding points
    # + runtime_bonus sum to the score, except when the 100 cap bites.
    explanation = [
        entry
        for rule in breakdown.values()
        for entry in rule["findings"]
        if entry["points"] > 0
    ]
    explanation.sort(key=lambda e: -e["points"])
    if runtime_bonus:
        explanation.append({
            "rule_id": "PS-RUNTIME-DELTA", "severity": "medium",
            "confidence": "medium", "introduced": True,
            "points": runtime_bonus, "file_path": None, "line_number": None,
        })
    if decision == "BLOCK":
        reason = f"Score {score} >= 70: strong introduced-risk evidence under policy."
    elif score >= 35:
        reason = f"Score {score} >= 35: suspicious indicators require human review."
    elif complete:
        reason = f"Score {score} < 35 with complete evidence."
    else:
        reason = (f"Score {score} < 35 but evidence is incomplete "
                  f"({', '.join(missing)}); missing evidence never yields ALLOW.")
    basis = verdict_basis(decision, score, complete, missing)
    return {"risk_score": score, "risk_label": label, "decision": decision,
            **basis,
            "analysis_complete": complete, "missing_evidence": missing,
            "score_breakdown": breakdown, "runtime_bonus": runtime_bonus,
            "score_explanation": explanation, "verdict_reason": reason,
            "score_type": "heuristic triage score; not a probability"}


def verdict_basis(decision: str, score: int, analysis_complete: bool,
                  missing_evidence: list | None = None,
                  advisory_malicious: bool = False,
                  advisory_ids: list | None = None,
                  ml: dict | None = None,
                  dependency_coverage_status: str | None = None) -> dict:
    """Why the verdict is what it is — the distinction that matters most
    is a BLOCK confirmed by a known-malicious advisory (evidence exists;
    static/sandbox analysis was deliberately not run on the artifact)
    versus a fail-closed REVIEW/INCOMPLETE because evidence is missing.
    Analysis unavailability must never read as confirmed malware, and a
    confirmed advisory block must never read as 'analysis unavailable'
    merely because dependency coverage is analysis_unavailable."""
    missing = list(missing_evidence or [])
    ml = ml or {}
    if ml.get("status") == "scored":
        ml_text = (f"ML (advisory only, synthetic-fixture demo model) "
                   f"probability {ml.get('probability')}; "
                   + ("it escalated ALLOW to REVIEW."
                      if ml.get("escalated_allow_to_review")
                      else "it did not change the decision."))
    elif ml.get("status") == "not_run_advisory_block":
        ml_text = "ML was not run (advisory block; artifact never downloaded)."
    else:
        ml_text = f"ML did not contribute (status: {ml.get('status', 'not_run')})."
    coverage_text = (f" Dependency coverage: {dependency_coverage_status}."
                     if dependency_coverage_status else "")
    if advisory_malicious:
        basis = "advisory_known_malicious"
        ids = ", ".join(advisory_ids or []) or "known-malicious advisory"
        explanation = (
            f"BLOCK is confirmed by advisory evidence ({ids}): this exact "
            "release is listed as malicious/compromised, so the artifact was "
            "not downloaded or executed and static/sandbox/dependency "
            "analysis was deliberately not run. Coverage fields such as "
            "analysis_unavailable describe that deliberate non-analysis, "
            "not uncertainty about the block. " + ml_text)
    elif decision == "ALLOW":
        basis = "clean_complete"
        explanation = (
            f"ALLOW: score {score} < 35 with complete required evidence; "
            "no advisory listing. " + ml_text + coverage_text)
    elif decision == "BLOCK":
        basis = "evidence_based"
        explanation = (
            f"BLOCK from analysed evidence: score {score} >= 70 from "
            "introduced findings/runtime behaviour (see score_explanation), "
            "not from an advisory listing. " + ml_text + coverage_text)
    elif score >= 35:
        basis = "evidence_based"
        explanation = (
            f"REVIEW from analysed evidence: score {score} >= 35; "
            "suspicious indicators require human review"
            + (f"; evidence is also incomplete ({', '.join(missing)})."
               if missing else ".")
            + " This is suspicion, not confirmed malware. "
            + ml_text + coverage_text)
    else:
        basis = "incomplete_evidence"
        explanation = (
            f"REVIEW (fail-closed): score {score} < 35 but required "
            f"evidence is missing ({', '.join(missing) or 'incomplete analysis'}); "
            "missing evidence never yields ALLOW. This is NOT a finding "
            "that the package is malicious. " + ml_text + coverage_text)
    return {"verdict_basis": basis, "verdict_explanation": explanation,
            "ml_contribution": ml_text}
