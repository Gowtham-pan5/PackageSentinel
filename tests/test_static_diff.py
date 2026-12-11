from backend.static_analysis.dependency_diff import diff_dependencies
from backend.static_analysis.code_indicators import find_indicators


def test_dependency_diff():
    d = diff_dependencies({"a": "1"}, {"a": "2", "b": "1"})
    assert "b" in d["added"] and "a" in d["changed"]


def test_only_new_indicators_reported():
    old = {"x.js": "fetch('http://old.example.com')"}
    new = {"x.js": "fetch('http://old.example.com'); fetch('http://evil.example.com')"}
    out = find_indicators(new, old)
    assert out["urls"] == ["http://evil.example.com"]
