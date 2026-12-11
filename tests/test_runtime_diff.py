from backend.sandbox.runtime_diff import diff_runtime


def test_new_events_only():
    prev = [{"type": "file", "detail": "/tmp/a", "timestamp": 0}]
    new = prev + [{"type": "network", "detail": "1.2.3.4:6667", "timestamp": 1}]
    out = diff_runtime(new, prev)
    assert len(out["new_events"]) == 1 and "network" in out["by_type"]
