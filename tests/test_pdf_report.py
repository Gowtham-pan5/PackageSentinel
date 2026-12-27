from pathlib import Path

from packagesentinel.reporting.pdf_report import create_pdf_report


def test_pdf_report_is_created(tmp_path):
    report = {
        "report_id": "test123", "created_at": "2026-12-22T00:00:00Z", "ecosystem": "npm",
        "package": "demo-package", "previous_version": "1.0.0", "candidate_version": "1.1.0",
        "decision": "REVIEW", "risk_score": 24, "risk_label": "LOW", "analysis_complete": False,
        "summary": "Test report.", "completeness": {}, "dependency_changes": {},
        "findings": [{"source": "static", "severity": "high", "title": "Child process execution",
                      "rule_id": "PS-NODE-CHILD", "file_path": "package/install.js", "line_number": 7,
                      "confidence": "medium", "introduced_in_candidate": True,
                      "description": "Launches a child process.", "potential_impact": "Could run shell commands.",
                      "code_snippet": "child_process.exec('echo demo')"}],
        "runtime": {"previous_ebpf_status": "not_run", "candidate_ebpf_status": "not_run", "new_events": []},
        "limitations": ["Test limitation."],
    }
    destination = tmp_path / "report.pdf"
    create_pdf_report(report, destination)
    assert destination.exists()
    assert destination.stat().st_size > 1000


def test_pdf_with_inventory_and_incomplete_verdict(tmp_path):
    report = {
        "report_id": "inc1", "created_at": "2026-12-27T00:00:00Z", "ecosystem": "pypi",
        "package": "demo", "previous_version": None, "candidate_version": "0.1.0",
        "decision": "INCOMPLETE", "risk_score": 0, "risk_label": "UNKNOWN", "analysis_complete": False,
        "summary": "eBPF unavailable.", "completeness": {}, "dependency_changes": {},
        "dependency_inventory": [{"package": "requests", "version": "2.32.0", "parent": None,
                                   "analysis_status": "partial", "findings_count": 1, "verdict": "REVIEW"}],
        "findings": [], "runtime": {}, "limitations": ["Test."],
    }
    out = tmp_path / "inc.pdf"
    create_pdf_report(report, out)
    assert out.stat().st_size > 1000
