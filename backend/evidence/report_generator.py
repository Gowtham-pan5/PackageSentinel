"""Build the explainable per-release report."""
import uuid
from backend.evidence import evidence_store


def build_report(req, static: dict, runtime: dict, verdict: dict) -> dict:
    report = {
        "scan_id": uuid.uuid4().hex,
        "package": req.package,
        "ecosystem": req.ecosystem,
        "version": req.version,
        "verdict": verdict,
        "static_evidence": static,
        "runtime_evidence": runtime["by_type"],
    }
    evidence_store.save(report["scan_id"], report)
    return report
