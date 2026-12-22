from packagesentinel.analysis.archive import SourceFile
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.analysis.diff import compare_findings, dependency_diff


def test_static_analyzer_reports_exact_line_number():
    files = [SourceFile("package/index.js", "const ok = true;\nrequire('child_process').exec('echo demo');\n")]
    findings, stats = analyze_files(files, "npm")
    child = [item for item in findings if item.rule_id == "PS-NODE-CHILD"]
    assert len(child) == 1
    assert child[0].line_number == 2
    assert child[0].file_path == "package/index.js"
    assert stats["lines_inspected"] == 2


def test_npm_lifecycle_hook_is_reported_as_context_not_proof():
    files = [SourceFile("package/package.json", '{"scripts":{"postinstall":"node setup.js"}}')]
    findings, _ = analyze_files(files, "npm")
    hook = next(item for item in findings if item.rule_id == "PS-NPM-LIFECYCLE")
    assert hook.severity == "medium"
    assert "not proof" not in hook.description.lower()  # Its description explains automatic execution, not guilt.


def test_new_vs_persistent_findings():
    files_prev = [SourceFile("pkg/a.py", "print('hello')\n")]
    files_new = [SourceFile("pkg/a.py", "print('hello')\nimport os\nos.system('echo test')\n")]
    prev, _ = analyze_files(files_prev, "pypi")
    new, _ = analyze_files(files_new, "pypi")
    introduced, persistent = compare_findings(prev, new)
    assert any(item.rule_id == "PS-PY-SUBPROCESS" for item in introduced)
    assert not persistent


def test_dependency_diff():
    result = dependency_diff({"a": "1", "b": "2"}, {"b": "3", "c": "4"})
    assert result["added"] == {"c": "4"}
    assert result["removed"] == {"a": "1"}
    assert result["changed"] == {"b": {"previous": "2", "candidate": "3"}}
