"""Per-dependency static analysis: mocked network, nothing downloaded,
dependency code never executed. Failures must never read as safe."""
from pathlib import Path
from types import SimpleNamespace

from packagesentinel.analysis.dependency_scan import scan_dependencies
from packagesentinel.analysis.engine import _dependency_coverage
from packagesentinel.analyzer.dependency_resolver import (
    parse_lockfile, parse_requirements)
from packagesentinel.models import Finding


def graph(deps, status="complete"):
    nodes = [{"name": "root", "version": "1.0", "depth": 0, "parents": []}]
    for name, version, depth, parents in deps:
        nodes.append({"name": name, "version": version, "depth": depth,
                      "parents": parents})
    return {"status": status, "nodes": nodes, "errors": [], "conflicts": []}


def ok_advisory(eco, name, version):
    return SimpleNamespace(checked=True, is_known_malicious=False,
                           malicious_advisories=[])


def fake_collector(version_map=None):
    def resolve(eco, name, version):
        v = (version_map or {}).get(name, version)
        return SimpleNamespace(candidate=SimpleNamespace(
            version=v, local_path=None, hash_verified=True))
    return SimpleNamespace(resolve=resolve)


def fake_downloader(artifact, dest, max_bytes, timeout):
    artifact.local_path = Path(dest) / "pkg.tgz"
    return artifact


def fake_reader(path):
    return [SimpleNamespace(path="mod.py", content="x=1")], [], {}


def fake_analyzer(files, eco):
    return [Finding(rule_id="PS-TEST", title="t", severity="high",
                    confidence="high", description="d", potential_impact="i",
                    file_path="mod.py", line_number=1, score=10)], {}


def run(g, tmp_path, **kw):
    defaults = dict(collector=fake_collector(), advisory_check=ok_advisory,
                    downloader=fake_downloader, analyzer=fake_analyzer,
                    archive_reader=fake_reader, enabled=True)
    defaults.update(kw)
    return scan_dependencies("pypi", g, tmp_path, **defaults)


def test_node_analyzed_with_ancestry(tmp_path):
    g = graph([("a", "1.0", 1, ["root==1.0"]),
               ("b", "2.0", 2, ["a==1.0"])])
    result = run(g, tmp_path)
    assert [n["status"] for n in result["nodes"]] == ["ANALYZED", "ANALYZED"]
    assert result["nodes"][1]["ancestry"] == ["root==1.0", "a==1.0", "b==2.0"]
    assert result["nodes"][0]["direct"] is True
    assert result["nodes"][1]["direct"] is False
    assert result["analyzed"] == 2
    assert result["findings"][0].file_path.startswith("dependency:a@1.0/")
    cov = _dependency_coverage(g, result)
    assert cov["status"] == "fully_analyzed" and cov["analyzed_nodes"] == 2
    assert cov["nodes"] and cov["individual_dependency_scan"] is True


def test_node_failure_is_analysis_failed_never_safe(tmp_path):
    def boom(eco, name, version):
        raise RuntimeError("registry down")
    g = graph([("a", "1.0", 1, ["root==1.0"])])
    result = run(g, tmp_path, collector=SimpleNamespace(resolve=boom))
    assert result["nodes"][0]["status"] == "ANALYSIS_FAILED"
    assert "registry down" in result["nodes"][0]["error"]
    assert _dependency_coverage(g, result)["status"] == "inventory_only"


def test_version_substitution_refused(tmp_path):
    g = graph([("a", "1.0", 1, ["root==1.0"])])
    result = run(g, tmp_path, collector=fake_collector({"a": "9.9"}))
    assert result["nodes"][0]["status"] == "ANALYSIS_FAILED"
    assert "refusing substitution" in result["nodes"][0]["error"]


def test_advisory_node_unavailable_and_block_evidence(tmp_path):
    adv = SimpleNamespace(id="MAL-2026-1", summary="bad", source="osv")
    def malicious(eco, name, version):
        return SimpleNamespace(checked=True, is_known_malicious=True,
                               malicious_advisories=[adv])
    downloads = []
    def dl(artifact, dest, max_bytes, timeout):
        downloads.append(artifact)
        return fake_downloader(artifact, dest, max_bytes, timeout)
    g = graph([("evil", "1.0", 1, ["root==1.0"])])
    result = run(g, tmp_path, advisory_check=malicious, downloader=dl)
    assert result["nodes"][0]["status"] == "UNAVAILABLE"
    assert result["nodes"][0]["advisory_ids"] == ["MAL-2026-1"]
    assert downloads == []  # never downloaded
    assert result["findings"][0].rule_id == "PS-ADVISORY-MALICIOUS-DEPENDENCY"
    assert result["findings"][0].score == 100


def test_bound_and_disabled_and_partial_coverage(tmp_path):
    g = graph([(f"n{i}", "1.0", 1, ["root==1.0"]) for i in range(5)])
    result = run(g, tmp_path, max_nodes=2)
    statuses = [n["status"] for n in result["nodes"]]
    assert statuses == ["ANALYZED", "ANALYZED", "INVENTORIED",
                        "INVENTORIED", "INVENTORIED"]
    assert _dependency_coverage(g, result)["status"] == "partially_analyzed"

    disabled = run(g, tmp_path, enabled=False)
    assert all(n["status"] == "RESOLVED" for n in disabled["nodes"])
    cov = _dependency_coverage(g, disabled)
    assert cov["status"] == "inventory_only" and cov["analyzed_nodes"] == 0


def test_lockfile_v3_and_hostile_resolved_url():
    parsed = parse_lockfile({
        "lockfileVersion": 3,
        "packages": {
            "": {"name": "root", "version": "1.0.0"},
            "node_modules/a": {
                "version": "1.0.0",
                "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                "integrity": "sha512-abc"},
            "node_modules/a/node_modules/@scope/b": {
                "version": "2.0.0",
                "resolved": "https://169.254.169.254/latest/meta-data/"},
            "node_modules/c": {
                "version": "3.0.0",
                "resolved": "https://evil.example.com/c.tgz"},
        }})
    by_name = {n["name"]: n for n in parsed["nodes"]}
    assert by_name["a"]["registry_host_ok"] is True
    assert by_name["a"]["integrity"] == "sha512-abc"
    assert by_name["@scope/b"]["depth"] == 2
    assert by_name["@scope/b"]["registry_host_ok"] is False
    assert by_name["c"]["registry_host_ok"] is False
    assert any("outside allowlisted" in w for w in parsed["warnings"])


def test_lockfile_v1_nested():
    parsed = parse_lockfile({
        "lockfileVersion": 1,
        "dependencies": {"a": {"version": "1.0.0",
                               "resolved": "https://registry.npmjs.org/a/-/a-1.0.0.tgz",
                               "dependencies": {"b": {"version": "2.0.0"}}}}})
    assert [(n["name"], n["depth"]) for n in parsed["nodes"]] == [("a", 1), ("b", 2)]


def test_requirements_parse_and_hostile_lines():
    parsed = parse_requirements(
        "requests==2.32.4\n"
        "Flask>=3.0\n"
        "uvicorn[standard]==0.30.0\n"
        "--index-url https://evil.example.com/simple\n"
        "git+https://github.com/x/y.git\n"
        "# comment\n")
    by_name = {n["name"]: n for n in parsed["nodes"]}
    assert by_name["requests"]["resolved"] is True
    assert by_name["requests"]["version"] == "2.32.4"
    assert by_name["flask"]["resolved"] is False
    assert by_name["uvicorn"]["extras"] == ["standard"]
    assert any("index-url" in w for w in parsed["warnings"])
    assert any("direct-URL" in w for w in parsed["warnings"])

def test_dependency_findings_scored_as_persistent():
    from packagesentinel.analysis.risk import score_findings
    from packagesentinel.models import Finding
    findings = [Finding(rule_id="PS-NODE-FS", title="t", severity="high",
                        file_path=f"dependency:p{i}@1/index.js", line_number=1, confidence="high", description="d", potential_impact="i",
                        introduced_in_candidate=False, score=16)
                for i in range(50)]
    score, _ = score_findings(findings)
    assert score < 35
