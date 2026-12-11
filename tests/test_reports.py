from types import SimpleNamespace
from backend.evidence.report_generator import build_report


def test_report_has_verdict(tmp_path, monkeypatch):
    monkeypatch.setattr("backend.evidence.evidence_store.REPORTS_DIR", str(tmp_path))
    req = SimpleNamespace(package="demo", ecosystem="npm", version="1.0.0")
    r = build_report(req, {}, {"by_type": {}}, {"decision": "allow", "score": 0.0})
    assert r["verdict"]["decision"] == "allow"
