from packagesentinel.storage.db import EvidenceStore


def _report(i, package):
    return {"report_id": f"r{i}", "created_at": f"2026-12-2{i}T00:00:00Z", "ecosystem": "npm",
            "package": package, "candidate_version": "1.0.0", "decision": "REVIEW", "risk_score": 10}


def test_list_recent_orders_and_searches(tmp_path):
    store = EvidenceStore(tmp_path / "e.sqlite3")
    store.save(_report(1, "alpha"))
    store.save(_report(2, "beta"))
    rows = store.list_recent()
    assert [r["package"] for r in rows] == ["beta", "alpha"]
    assert [r["package"] for r in store.list_recent(query="alp")] == ["alpha"]
    assert store.list_recent(query="zzz") == []
