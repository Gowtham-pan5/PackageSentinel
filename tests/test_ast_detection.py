"""Python AST detection: real calls fire, comments/docstrings/strings don't,
and AST+regex never double-count the same rule/file/line."""
from packagesentinel.analysis.archive import SourceFile
from packagesentinel.analysis.static_analyzer import analyze_files


def run(src, path="pkg/mod.py"):
    findings, stats = analyze_files([SourceFile(path, src)], "pypi")
    return findings, stats


def test_ast_eval_in_code_not_in_comment_string_docstring():
    src = ('# eval("comment")\n'
           '"""exec(docstring)"""\n'
           's = "eval(string)"\n'
           'eval("1+1")\n')
    findings, stats = run(src)
    execs = [f for f in findings if f.rule_id == "PS-PY-EXEC"]
    assert len(execs) == 1 and execs[0].line_number == 4
    assert execs[0].confidence == "high"
    assert stats["ast_files_parsed"] == 1


def test_ast_aliases_and_calls():
    src = ("import subprocess as sp\n"
           "from os import system\n"
           "import pickle\n"
           "sp.run(['ls'])\n"
           "system('id')\n"
           "pickle.loads(b'x')\n"
           "__import__('os')\n")
    findings, _ = run(src)
    rules = {(f.rule_id, f.line_number) for f in findings}
    assert ("PS-PY-SUBPROCESS", 4) in rules
    assert ("PS-PY-SUBPROCESS", 5) in rules
    assert ("PS-PY-PICKLE", 6) in rules
    assert ("PS-PY-EXEC", 7) in rules


def test_ast_socket_and_sensitive_open():
    src = ("import socket\n"
           "sock = socket.socket()\n"
           "sock.connect(('203.0.113.1', 443))\n"
           "open('/home/u/.ssh/id_rsa').read()\n"
           "open('README.md').read()\n")
    findings, _ = run(src)
    rules = {(f.rule_id, f.line_number) for f in findings}
    assert ("PS-NETWORK", 3) in rules
    assert ("PS-CREDENTIAL-PATH", 4) in rules
    assert not any(f.line_number == 5 for f in findings)


def test_no_double_count_ast_and_regex_same_line():
    findings, _ = run("eval('x')\nimport subprocess\nsubprocess.run(['ls'])\n")
    keys = [(f.rule_id, f.file_path, f.line_number) for f in findings]
    assert len(keys) == len(set(keys))
    assert sum(1 for f in findings if f.rule_id == "PS-PY-EXEC") == 1
    assert sum(1 for f in findings if f.rule_id == "PS-PY-SUBPROCESS") == 1


def test_syntax_error_falls_back_to_regex():
    findings, stats = run("def broken(:\n    eval('x')\n")
    assert stats["ast_parse_failures"] == 1
    assert any(f.rule_id == "PS-PY-EXEC" for f in findings)


def test_finding_fields_complete():
    findings, _ = run("eval('x')\n")
    f = findings[0]
    assert f.rule_id and f.severity and f.confidence == "high"
    assert f.file_path == "pkg/mod.py" and f.line_number == 1
    assert f.description and f.code_snippet
