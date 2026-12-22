"""Build a clearly labelled synthetic PDF example without executing the sample code."""
from pathlib import Path
import sys

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT))

from packagesentinel.analysis.archive import SourceFile
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.reporting.pdf_report import create_pdf_report

files = [
    SourceFile("package/package.json", '{"name":"demo-fixture","version":"1.1.0","scripts":{"postinstall":"node install.js"}}'),
    SourceFile("package/install.js", "const child_process = require('child_process');\nchild_process.exec('echo PackageSentinel sandbox-only demonstration');\n"),
]
findings, stats = analyze_files(files, "npm")
report = {
    "report_id": "DEMO-ONLY", "created_at": "2026-12-22T12:00:00+00:00", "ecosystem": "npm",
    "package": "demo-fixture", "previous_version": "1.0.0", "candidate_version": "1.1.0",
    "decision": "REVIEW", "risk_score": 28, "risk_label": "LOW", "analysis_complete": False,
    "summary": "Illustrative report generated from a synthetic source fixture. The fixture code was inspected but never executed.",
    "completeness": {"candidate_artifact_verified": False, "previous_artifact_verified": False,
                     "candidate_sandbox_completed": False, "previous_sandbox_completed": False,
                     "ebpf_candidate": False, "ebpf_previous": False, "dependency_tree_complete": False},
    "dependency_changes": {"added": {}, "removed": {}, "changed": {}, "coverage": "synthetic"},
    "findings": [item.model_dump() for item in findings],
    "runtime": {"previous_ebpf_status": "not_run", "candidate_ebpf_status": "not_run", "new_events": [], "new_event_counts": {}},
    "limitations": ["SYNTHETIC EXAMPLE ONLY - not a real package verdict.",
                    "No package installation or untrusted code execution occurred.",
                    "Runtime and eBPF telemetry are intentionally absent from this example."],
}
output = PROJECT_ROOT / "reports" / "PackageSentinel_Illustrative_Report.pdf"
create_pdf_report(report, output)
print(output)
