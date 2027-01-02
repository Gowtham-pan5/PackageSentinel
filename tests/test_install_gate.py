from packagesentinel.gate import (
    parse_install_command,
    protection_status,
    resolve_real_tool,
    run_gate,
)


def test_parse_each_tool():
    cases = [
        ("pip", ["install", "requests==2.32.4"], "pypi", [("requests", "2.32.4")]),
        ("pip3", ["install", "flask"], "pypi", [("flask", None)]),
        ("uv", ["pip", "install", "httpx==0.27.0"], "pypi", [("httpx", "0.27.0")]),
        ("uv", ["add", "rich"], "pypi", [("rich", None)]),
        ("poetry", ["add", "django==5.0"], "pypi", [("django", "5.0")]),
        ("npm", ["install", "express@4.18.3"], "npm", [("express", "4.18.3")]),
        ("npm", ["i", "lodash"], "npm", [("lodash", None)]),
        ("pnpm", ["add", "react@18.2.0"], "npm", [("react", "18.2.0")]),
        ("yarn", ["add", "vue"], "npm", [("vue", None)]),
    ]
    for tool, argv, eco, pkgs in cases:
        p = parse_install_command(tool, argv)
        assert p.is_install and p.supported and p.ecosystem == eco and p.packages == pkgs, (tool, argv, p)


def test_parse_multi_extras_scoped():
    p = parse_install_command("pip", ["install", "requests[security]==2.32.4", "flask", "--quiet"])
    assert p.packages == [("requests", "2.32.4"), ("flask", None)]
    p = parse_install_command("npm", ["install", "@angular/core@17.0.0", "rxjs"])
    assert p.packages == [("@angular/core", "17.0.0"), ("rxjs", None)]


def test_parse_leading_global_flags_do_not_bypass():
    cases = [
        ("pip", ["--no-cache-dir", "install", "requests==2.32.4"], "pypi", [("requests", "2.32.4")]),
        ("pip", ["-q", "install", "flask"], "pypi", [("flask", None)]),
        ("pip3", ["--disable-pip-version-check", "install", "httpx"], "pypi", [("httpx", None)]),
        ("npm", ["--prefix", "/tmp/app", "install", "express@4.18.3"], "npm", [("express", "4.18.3")]),
        ("uv", ["--quiet", "pip", "install", "click"], "pypi", [("click", None)]),
        ("uv", ["pip", "--quiet", "install", "click==8.1.7"], "pypi", [("click", "8.1.7")]),
        ("pnpm", ["--dir", "/tmp/app", "add", "lodash"], "npm", [("lodash", None)]),
        ("yarn", ["--cwd", "/tmp/app", "add", "vue"], "npm", [("vue", None)]),
        ("poetry", ["--directory", "/tmp/app", "add", "django==5.0"], "pypi", [("django", "5.0")]),
    ]
    for tool, argv, eco, pkgs in cases:
        p = parse_install_command(tool, argv)
        assert p.is_install and p.supported and p.ecosystem == eco and p.packages == pkgs, (tool, argv, p)


def test_leading_unsupported_global_flag_fails_closed():
    for tool, argv in [
        ("npm", ["--registry=https://evil.example", "install", "express"]),
        ("npm", ["--registry", "https://evil.example", "install", "express"]),
        ("pip", ["--index-url", "https://evil.example", "install", "requests"]),
        ("pip", ["-i", "https://evil.example", "install", "requests"]),
    ]:
        p = parse_install_command(tool, argv)
        assert p.is_install and not p.supported, (tool, argv, p)


def test_double_dash_and_env_markers():
    p = parse_install_command("pip", ["install", "--", "requests==2.32.4"])
    assert p.is_install and p.supported and p.packages == [("requests", "2.32.4")]
    p = parse_install_command("pip", ["install", "tomli==2.0.1; python_version < '3.11'"])
    assert p.is_install and p.supported and p.packages == [("tomli", "2.0.1")]


def test_unsupported_fail_closed():
    for tool, argv in [
        ("pip", ["install", "-r", "requirements.txt"]),
        ("pip", ["install", "-e", "."]),
        ("pip", ["install", "https://evil.example/pkg.whl"]),
        ("pip", ["install", "git+https://github.com/x/y"]),
        ("pip", ["install", "--index-url", "https://evil.example", "requests"]),
        ("npm", ["install", "-g", "typescript"]),
        ("npm", ["install"]),
        ("pnpm", ["install"]),
        ("pip", ["install", "./local/pkg.tar.gz"]),
    ]:
        p = parse_install_command(tool, argv)
        assert p.is_install and not p.supported, (tool, argv)


def test_non_install_passthrough():
    p = parse_install_command("pip", ["list"])
    assert not p.is_install
    calls = []
    rc = run_gate("npm", ["--version"], analyzer=lambda *a: {},
                  executor=lambda t, a, e: calls.append((t, a)) or 0, env={})
    assert rc == 0 and calls == [("npm", ["--version"])]


def _run(decision, env=None):
    calls = []
    rc = run_gate("pip", ["install", "requests==2.32.4"],
                  analyzer=lambda e, n, v: {"decision": decision, "verdict_basis": "evidence_based",
                                            "risk_score": 10},
                  executor=lambda t, a, e: calls.append((t, a, e)) or 0, env=env or {})
    return rc, calls


def test_block_prevents_exec():
    rc, calls = _run("BLOCK")
    assert rc == 3 and calls == []


def test_review_prevents_exec_unless_override():
    rc, calls = _run("REVIEW")
    assert rc == 4 and calls == []
    rc, calls = _run("INCOMPLETE")
    assert rc == 4 and calls == []
    rc, calls = _run("REVIEW", env={"PACKAGESENTINEL_ALLOW_REVIEW": "1"})
    assert rc == 0 and len(calls) == 1


def test_unrecognized_verdict_fails_closed():
    for bad in ("ERROR", "UNKNOWN", "", "MAYBE", "PASS"):
        rc, calls = _run(bad)
        assert rc == 2 and calls == [], bad
        rc, calls = _run(bad, env={"PACKAGESENTINEL_ALLOW_REVIEW": "1"})
        assert rc == 2 and calls == [], bad


def test_allow_execs_original_argv_with_guard():
    rc, calls = _run("ALLOW")
    assert rc == 0
    tool, argv, env = calls[0]
    assert tool == "pip" and argv == ["install", "requests==2.32.4"]
    assert env["PACKAGESENTINEL_GATE_ACTIVE"] == "1"


def test_backend_failure_fail_closed():
    def boom(e, n, v):
        raise RuntimeError("backend down")
    calls = []
    rc = run_gate("npm", ["install", "express"], analyzer=boom,
                  executor=lambda t, a, e: calls.append(1) or 0, env={})
    assert rc == 2 and calls == []


def test_unsupported_exit_65_no_exec():
    calls = []
    rc = run_gate("pip", ["install", "-r", "req.txt"], analyzer=lambda *a: {},
                  executor=lambda t, a, e: calls.append(1) or 0, env={})
    assert rc == 65 and calls == []


def test_recursion_guard_passthrough():
    calls = []
    rc = run_gate("pip", ["install", "requests"],
                  analyzer=lambda *a: (_ for _ in ()).throw(AssertionError("must not analyze")),
                  executor=lambda t, a, e: calls.append((t, a)) or 7,
                  env={"PACKAGESENTINEL_GATE_ACTIVE": "1"})
    assert rc == 7 and calls == [("pip", ["install", "requests"])]


def test_multi_package_any_block_blocks_all():
    verdicts = {"good": "ALLOW", "bad": "BLOCK"}
    calls = []
    rc = run_gate("npm", ["install", "good", "bad"],
                  analyzer=lambda e, n, v: {"decision": verdicts[n]},
                  executor=lambda t, a, e: calls.append(1) or 0, env={})
    assert rc == 3 and calls == []


def test_resolve_real_tool_never_returns_shim_dir(tmp_path):
    sd = tmp_path / "shims"
    sd.mkdir()
    fake = sd / "pip"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    assert resolve_real_tool("pip", env={"PATH": str(sd), "PACKAGESENTINEL_SHIM_DIR": str(sd)}) is None


def test_protection_status_shape():
    s = protection_status()
    assert set(s) >= {"shims_installed", "shim_dir", "tools_covered", "shim_dir_first_on_path", "active", "bypasses"}
    assert s["bypasses"]


def test_bulk_installs_fail_closed():
    for tool, argv in [
        ("npm", ["ci"]), ("npm", ["clean-install"]), ("npm", ["ic"]),
        ("npm", ["x", "cowsay"]), ("npm", ["exec", "cowsay"]),
        ("npm", ["it"]), ("npm", ["install-test"]), ("npm", ["update"]),
        ("pnpm", ["fetch"]), ("pnpm", ["dlx", "cowsay"]), ("pnpm", ["exec", "cowsay"]),
        ("yarn", []), ("yarn", ["install"]), ("yarn", ["dlx", "cowsay"]),
        ("yarn", ["up"]), ("yarn", ["upgrade"]), ("yarn", ["global", "add", "typescript"]),
        ("poetry", ["install"]), ("poetry", ["update"]),
        ("uv", ["sync"]), ("uv", ["pip", "sync"]),
        ("pip", ["download", "requests"]), ("pip", ["wheel", "requests"]),
        ("pip3", ["download", "requests"]), ("pip3", ["wheel", "requests"]),
    ]:
        parsed = parse_install_command(tool, argv)
        assert parsed.is_install and not parsed.supported, (tool, argv, parsed)
