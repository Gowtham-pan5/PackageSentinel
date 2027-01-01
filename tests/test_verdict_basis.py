"""Verdict basis (v0.3.2): advisory-confirmed BLOCK vs evidence-based
vs fail-closed incomplete vs clean-complete, with ML contribution stated."""
from packagesentinel.analysis.risk import calculate_risk, verdict_basis
from packagesentinel.models import Finding

COMPLETE = {k: True for k in (
    "candidate_artifact_verified", "previous_artifact_verified",
    "candidate_sandbox_completed", "previous_sandbox_completed",
    "ebpf_candidate", "ebpf_previous", "dependency_tree_complete",
    "static_archive_inspection_complete")}


def test_advisory_block_is_confirmed_not_unavailable():
    # The durabletask 1.4.1 case: BLOCK 100, coverage analysis_unavailable.
    basis = verdict_basis(
        "BLOCK", 100, False, advisory_malicious=True,
        advisory_ids=["MAL-2026-4174"],
        ml={"status": "not_run_advisory_block"},
        dependency_coverage_status="analysis_unavailable")
    assert basis["verdict_basis"] == "advisory_known_malicious"
    assert "confirmed by advisory" in basis["verdict_explanation"]
    assert "deliberate" in basis["verdict_explanation"]
    assert "ML was not run" in basis["ml_contribution"]


def test_incomplete_review_is_fail_closed_not_malware():
    risk = calculate_risk([], {}, {**COMPLETE, "ebpf_candidate": False})
    assert risk["decision"] == "REVIEW"
    assert risk["verdict_basis"] == "incomplete_evidence"
    assert "NOT a finding" in risk["verdict_explanation"]
    assert "ebpf_candidate" in risk["verdict_explanation"]


def test_clean_complete_allow():
    risk = calculate_risk([], {}, COMPLETE)
    assert risk["decision"] == "ALLOW"
    assert risk["verdict_basis"] == "clean_complete"


def test_evidence_based_block_and_review():
    finding = Finding(rule_id="PS-PY-EXEC", title="t", severity="critical",
                      confidence="high", description="d",
                      potential_impact="i", file_path="a.py",
                      line_number=1, code_snippet="eval(x)",
                      introduced_in_candidate=True, score=80)
    other = finding.model_copy(update={"rule_id": "PS-CREDENTIAL-PATH",
                                       "code_snippet": "open(id_rsa)"})
    risk = calculate_risk([finding, other], {}, COMPLETE)
    assert risk["decision"] == "BLOCK"
    assert risk["verdict_basis"] == "evidence_based"
    basis = verdict_basis("REVIEW", 50, False, ["ebpf_candidate"],
                          ml={"status": "scored", "probability": 0.9,
                              "escalated_allow_to_review": True},
                          dependency_coverage_status="inventory_only")
    assert basis["verdict_basis"] == "evidence_based"
    assert "escalated ALLOW to REVIEW" in basis["ml_contribution"]
    assert "inventory_only" in basis["verdict_explanation"]
    assert "not confirmed malware" in basis["verdict_explanation"]


def test_ml_advisory_no_escalation_stated():
    basis = verdict_basis("ALLOW", 0, True,
                          ml={"status": "scored", "probability": 0.1})
    assert basis["verdict_basis"] == "clean_complete"
    assert "did not change the decision" in basis["ml_contribution"]
