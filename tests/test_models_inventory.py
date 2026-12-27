from packagesentinel.models import AnalyzeResponse, DependencyRecord


def test_incomplete_decision_and_inventory_default():
    r = AnalyzeResponse(report_id="x", ecosystem="npm", package="p", candidate_version="1",
                        decision="INCOMPLETE", risk_score=0, risk_label="UNKNOWN",
                        analysis_complete=False, summary="s")
    assert r.dependency_inventory == []
    d = DependencyRecord(package="a", version="1")
    assert d.verdict == "INCOMPLETE" and d.analysis_status == "not_analyzed"
