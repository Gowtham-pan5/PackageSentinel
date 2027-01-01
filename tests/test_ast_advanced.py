"""Advanced AST evasion detection (v0.3.2): indirect calls fire at
medium confidence; benign getattr/base64/chr/importlib use does not."""
from packagesentinel.analysis.archive import SourceFile
from packagesentinel.analysis.static_analyzer import analyze_files


def run(src):
    findings, _ = analyze_files([SourceFile("pkg/mod.py", src)], "pypi")
    return findings


def rules(src):
    return {(f.rule_id, f.line_number, f.confidence) for f in run(src)}


def test_getattr_folded_name_called():
    src = "import builtins\ngetattr(builtins, 'ev' + 'al')('1+1')\n"
    assert ("PS-PY-EXEC", 2, "medium") in rules(src)


def test_getattr_dangerous_attr_fetched():
    src = "import os\nfn = getattr(os, 'sys' + 'tem')\n"
    assert ("PS-PY-SUBPROCESS", 2, "medium") in rules(src)


def test_dunder_import_chain():
    src = "__import__('os').system('id')\n"
    assert ("PS-PY-SUBPROCESS", 1, "medium") in rules(src)


def test_importlib_import_module_chain_and_var():
    src = ("import importlib\n"
           "importlib.import_module('subprocess').run(['id'])\n"
           "m = importlib.import_module('os')\n"
           "m.system('id')\n")
    found = rules(src)
    assert ("PS-PY-SUBPROCESS", 2, "medium") in found
    assert ("PS-PY-SUBPROCESS", 4, "medium") in found


def test_aliased_builtin():
    src = "e = eval\ne('1+1')\nx = exec\nx('pass')\n"
    found = rules(src)
    assert ("PS-PY-EXEC", 2, "medium") in found
    assert ("PS-PY-EXEC", 4, "medium") in found


def test_decode_feeding_exec_direct_and_via_var():
    src = ("import base64, codecs\n"
           "exec(base64.b64decode('cGFzcw=='))\n"
           "payload = codecs.decode('cnff', 'rot13')\n"
           "eval(payload)\n")
    found = run(src)
    execs = {f.line_number: f for f in found if f.rule_id == "PS-PY-EXEC"}
    assert 2 in execs and "decode-then-execute" in execs[2].description
    assert 4 in execs and "decode-then-execute" in execs[4].description


def test_chr_built_string_to_exec():
    src = ("exec(''.join(map(chr, [112, 97, 115, 115])))\n"
           "code = chr(101) + chr(118) + chr(97) + chr(108)\n"
           "exec(code)\n")
    found = run(src)
    execs = {f.line_number: f for f in found if f.rule_id == "PS-PY-EXEC"}
    assert "chr()-built" in execs[1].description
    assert "chr()-built" in execs[3].description


def test_benign_fixtures_do_not_fire():
    src = ("import base64, json, importlib\n"
           "name = getattr(obj, 'name', 'default')\n"
           "loader = getattr(json, 'loads')\n"
           "img = base64.b64decode('iVBORw0KGgo=')\n"
           "letter = chr(65) + chr(66)\n"
           "mod = importlib.import_module('json')\n"
           "data = mod.loads('{}')\n"
           "print(name, img, letter, data)\n")
    found = run(src)
    assert not [f for f in found
                if f.rule_id in ("PS-PY-EXEC", "PS-PY-SUBPROCESS",
                                 "PS-PY-PICKLE")], found


def test_direct_still_high_confidence():
    assert ("PS-PY-EXEC", 1, "high") in rules("eval('1+1')\n")
