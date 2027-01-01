"""Dependency coverage must never imply unscanned dependencies were scanned,
and incomplete dependency evidence must never yield ALLOW."""
from packagesentinel.analysis.engine import _dependency_coverage
from packagesentinel.analysis.risk import calculate_risk

COMPLETE = {
    "candidate_artifact_verified": True, "previous_artifact_verified": True,
    "candidate_sandbox_completed": True, "previous_sandbox_completed": True,
    "ebpf_candidate": True, "ebpf_previous": True,
    "dependency_tree_complete": True, "static_archive_inspection_complete": True,
}


def graph(status, depths):
    return {"status": status,
            "nodes": [{"name": f"n{i}", "version": "1.0", "depth": d}
                      for i, d in enumerate(depths)],
            "errors": [], "conflicts": []}


def test_no_dependencies_complete_is_fully_analyzed():
    cov = _dependency_coverage(graph("complete", [0]))
    assert cov["status"] == "fully_analyzed"
    assert cov["total_dependencies"] == 0 and cov["analyzed_nodes"] == 0


def test_with_dependencies_is_inventory_only_not_scanned():
    cov = _dependency_coverage(graph("complete", [0, 1, 1, 2, 3]))
    assert cov["status"] == "inventory_only"
    assert cov["direct_dependencies"] == 2
    assert cov["transitive_dependencies"] == 2
    assert cov["total_dependencies"] == 4
    assert cov["analyzed_nodes"] == 0
    assert cov["individual_dependency_scan"] is False


def test_resolution_failure_and_not_run():
    failed = _dependency_coverage({**graph("incomplete", [0, 1]),
                                    "errors": ["conflict"]})
    assert failed["status"] == "resolution_failed"
    assert failed["errors"] == ["conflict"]
    assert _dependency_coverage(graph("not_run", []))["status"] == "analysis_unavailable"


def test_allow_blocked_when_dependency_evidence_incomplete():
    # Engine sets dependency_tree_complete only for fully_analyzed coverage;
    # risk must then refuse ALLOW even at score 0 with everything else done.
    for status in ("inventory_only", "resolution_failed", "analysis_unavailable",
                   "partially_analyzed"):
        completeness = {**COMPLETE, "dependency_tree_complete": status == "fully_analyzed"}
        result = calculate_risk([], {}, completeness)
        assert result["decision"] == "REVIEW", status
        assert "dependency_tree_complete" in result["missing_evidence"]
    assert calculate_risk([], {}, COMPLETE)["decision"] == "ALLOW"
