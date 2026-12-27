from packagesentinel.analysis.risk import calculate_risk
from packagesentinel.sandbox.runner import runtime_delta


def test_missing_evidence_never_auto_allows():
    result = calculate_risk([], {}, {})
    assert result["decision"] == "REVIEW"
    assert result["analysis_complete"] is False


def test_complete_low_risk_can_allow():
    completeness = {
        "candidate_artifact_verified": True,
        "previous_artifact_verified": True,
        "candidate_sandbox_completed": True,
        "previous_sandbox_completed": True,
        "ebpf_candidate": True,
        "ebpf_previous": True,
        "dependency_tree_complete": True,
        "static_archive_inspection_complete": True,
    }
    result = calculate_risk([], {}, completeness)
    assert result["decision"] == "ALLOW"
    assert result["risk_score"] == 0


def test_runtime_difference_counts_only_new_events():
    previous = {"status": "completed", "ebpf_status": "completed", "events": [
        {"event_type": "EXECVE", "process": "python", "target": "/usr/bin/python"}
    ]}
    candidate = {"status": "completed", "ebpf_status": "completed", "events": [
        {"event_type": "EXECVE", "process": "python", "target": "/usr/bin/python"},
        {"event_type": "CONNECT", "process": "node", "target": "fd:5"}
    ]}
    delta = runtime_delta(previous, candidate)
    assert len(delta["new_events"]) == 1
    assert delta["new_events"][0]["event_type"] == "CONNECT"
    assert delta["new_event_counts"] == {"CONNECT": 1}
