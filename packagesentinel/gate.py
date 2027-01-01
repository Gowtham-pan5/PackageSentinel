"""Linux install-protection gate.

Shims for pip/pip3/uv/poetry/npm/pnpm/yarn (linux/shims/) invoke
``python -m packagesentinel.gate <tool> <args...>``. Install commands are
parsed, every named package is analysed BEFORE the real package manager
runs (so lifecycle/build hooks cannot execute on the host pre-decision),
and the real tool is executed only on an all-ALLOW verdict (or explicit
PACKAGESENTINEL_ALLOW_REVIEW=1 for REVIEW). Everything else fails closed.

This is opt-in, PATH-based interception only. It is NOT desktop-wide
monitoring: invoking a tool by absolute path, ``python -m pip``, sudo,
corepack, or a PATH where the shim dir is not first all bypass it.
See docs/LINUX_INSTALL_PROTECTION.md for the exact matrix.
"""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path

TOOLS = ("pip", "pip3", "uv", "poetry", "npm", "pnpm", "yarn")
PY_TOOLS = {"pip", "pip3", "uv", "poetry"}
INSTALL_VERBS = {
    "pip": {"install"}, "pip3": {"install"},
    "uv": {"add"},  # plus "uv pip install" handled specially
    "poetry": {"add"},
    "npm": {"install", "i", "add"},
    "pnpm": {"add", "install", "i"},
    "yarn": {"add"},
}
# Flags that take a separate value argument (skipped during package scan).
VALUE_FLAGS = {
    "-i", "--index-url", "--extra-index-url", "-f", "--find-links",
    "-t", "--target", "--prefix", "--root", "-c", "--constraint",
    "--registry", "--cache", "--python", "-p", "--platform",
    "--python-version", "--implementation", "--abi", "--group",
    "--save-prefix", "--tag", "--workspace", "-w", "--filter",
}
UNSUPPORTED_FLAGS = {
    "-r": "requirements file installs are not gated package-by-package",
    "--requirement": "requirements file installs are not gated package-by-package",
    "-e": "editable installs are not supported",
    "--editable": "editable installs are not supported",
    "-g": "global installs are not supported",
    "--global": "global installs are not supported",
    "--index-url": "custom index URLs are not supported",
    "-i": "custom index URLs are not supported",
    "--extra-index-url": "custom index URLs are not supported",
    "--registry": "custom registry URLs are not supported",
    "-f": "find-links installs are not supported",
    "--find-links": "find-links installs are not supported",
}
EXIT_BLOCK, EXIT_REVIEW, EXIT_ERROR, EXIT_UNSUPPORTED = 3, 4, 2, 65


@dataclass
class ParsedInstall:
    ecosystem: str | None = None
    packages: list[tuple[str, str | None]] = field(default_factory=list)
    supported: bool = True
    reason: str = ""
    passthrough_args: list[str] = field(default_factory=list)
    is_install: bool = False


def _unsupported(ecosystem: str, reason: str, argv: list[str]) -> ParsedInstall:
    return ParsedInstall(ecosystem=ecosystem, supported=False, reason=reason,
                         passthrough_args=list(argv), is_install=True)


def _parse_py_spec(spec: str) -> tuple[str, str | None] | None:
    m = re.match(r"^([A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9]|[A-Za-z0-9])"
                 r"(\[[A-Za-z0-9,._-]+\])?\s*(==|>=|<=|~=|!=|>|<)?\s*([A-Za-z0-9.!+*_-]+)?$", spec)
    if not m:
        return None
    name, _extras, op, ver = m.group(1), m.group(2), m.group(3), m.group(4)
    if op and op != "==":
        return (name, None)  # range: analyse latest, version unpinned
    return (name, ver if op == "==" else None)


def _parse_npm_spec(spec: str) -> tuple[str, str | None] | None:
    if spec.startswith("@"):
        m = re.match(r"^(@[A-Za-z0-9._-]+/[A-Za-z0-9._-]+)(?:@(.+))?$", spec)
    else:
        m = re.match(r"^([A-Za-z0-9._-]+)(?:@(.+))?$", spec)
    if not m:
        return None
    name, ver = m.group(1), m.group(2)
    if ver and not re.match(r"^[0-9][A-Za-z0-9.+-]*$", ver):
        ver = None  # dist-tag/range: analyse latest
    return (name, ver)


def parse_install_command(tool: str, argv: list[str]) -> ParsedInstall:
    argv = list(argv)
    ecosystem = "pypi" if tool in PY_TOOLS else "npm"
    if tool not in TOOLS:
        return ParsedInstall(supported=False, reason=f"unknown tool {tool}",
                             passthrough_args=argv)
    args = argv
    # Bulk/manifest installs execute hooks for many packages at once and
    # cannot be gated package-by-package: fail closed, never passthrough.
    bulk = {("npm", "ci"), ("yarn", "install"), ("poetry", "install"),
            ("uv", "sync"), ("pip", "download"), ("pip3", "download"),
            ("pnpm", "fetch"), ("npm", "exec"), ("pnpm", "dlx"), ("yarn", "dlx")}
    if args and (tool, args[0]) in bulk:
        return _unsupported(ecosystem,
                            f"{tool} {args[0]} is a bulk/manifest install and is not gated",
                            argv)
    if tool == "uv" and args[:2] == ["pip", "install"]:
        rest = args[2:]
    elif args and args[0] in INSTALL_VERBS[tool]:
        rest = args[1:]
    else:
        return ParsedInstall(ecosystem=ecosystem, passthrough_args=argv)

    packages: list[tuple[str, str | None]] = []
    i = 0
    while i < len(rest):
        tok = rest[i]
        flag = tok.split("=", 1)[0]
        if flag in UNSUPPORTED_FLAGS:
            return _unsupported(ecosystem, UNSUPPORTED_FLAGS[flag], argv)
        if tok.startswith("-"):
            if flag in VALUE_FLAGS and "=" not in tok:
                i += 2
            else:
                i += 1
            continue
        if "://" in tok or tok.startswith(("git+", "hg+", "svn+", ".", "/", "~")) \
                or tok.endswith((".whl", ".tar.gz", ".tgz", ".zip")):
            return _unsupported(ecosystem, f"local/URL/VCS install not supported: {tok}", argv)
        parsed = _parse_py_spec(tok) if ecosystem == "pypi" else _parse_npm_spec(tok)
        if parsed is None:
            return _unsupported(ecosystem, f"unparseable package spec: {tok}", argv)
        packages.append(parsed)
        i += 1
    if not packages:
        return _unsupported(ecosystem,
                            "install with no named packages (lockfile/manifest install) is not gated",
                            argv)
    return ParsedInstall(ecosystem=ecosystem, packages=packages, supported=True,
                         passthrough_args=argv, is_install=True)


def shim_dir() -> Path:
    return Path(os.environ.get(
        "PACKAGESENTINEL_SHIM_DIR",
        str(Path.home() / ".local/share/packagesentinel/shims")))


def resolve_real_tool(tool: str, env: dict | None = None) -> str | None:
    env = os.environ if env is None else env
    override = env.get(f"PACKAGESENTINEL_REAL_{tool.upper()}")
    if override:
        return override
    sd = str(shim_dir())
    for entry in env.get("PATH", "").split(os.pathsep):
        if not entry or os.path.abspath(entry) == os.path.abspath(sd):
            continue
        cand = Path(entry) / tool
        if cand.is_file() and os.access(cand, os.X_OK):
            return str(cand)
    return shutil.which(tool)


def protection_status() -> dict:
    sd = shim_dir()
    installed = [t for t in TOOLS if (sd / t).is_file()]
    on_path = str(sd) in os.environ.get("PATH", "").split(os.pathsep)
    return {
        "shims_installed": bool(installed),
        "shim_dir": str(sd),
        "tools_covered": installed,
        "shim_dir_on_path": on_path,
        "active": bool(installed) and on_path,
        "bypasses": [
            "invoking the real tool by absolute path",
            "python -m pip / python -m ensurepip",
            "sudo (different PATH)",
            "corepack-managed yarn/pnpm outside PATH shims",
            "shim dir not first on PATH",
            "direct tarball/URL installs (blocked by gate, but bypass if tool invoked directly)",
        ],
    }


def _default_analyzer(ecosystem: str, name: str, version: str | None) -> dict:
    from packagesentinel.analysis.engine import AnalysisEngine
    from packagesentinel.models import AnalyzeRequest
    engine = AnalysisEngine()
    return engine.analyze(AnalyzeRequest(ecosystem=ecosystem, package=name,
                                         version=version, run_sandbox=True))


def _default_executor(tool: str, argv: list[str], env: dict) -> int:
    real = resolve_real_tool(tool, env)
    if not real:
        print(f"PackageSentinel gate: real {tool} not found on PATH", file=sys.stderr)
        return EXIT_ERROR
    return subprocess.run([real, *argv], env=env).returncode


def run_gate(tool: str, argv: list[str], analyzer=None, executor=None,
             env: dict | None = None) -> int:
    env = dict(os.environ if env is None else env)
    executor = executor or _default_executor
    if env.get("PACKAGESENTINEL_GATE_ACTIVE") == "1":
        return executor(tool, list(argv), env)  # recursion guard: passthrough
    parsed = parse_install_command(tool, list(argv))
    if not parsed.is_install:
        return executor(tool, list(argv), env)
    if not parsed.supported:
        print(f"PackageSentinel gate: unsupported install blocked (fail closed): "
              f"{parsed.reason}", file=sys.stderr)
        return EXIT_UNSUPPORTED
    analyzer = analyzer or _default_analyzer
    decisions = []
    for name, version in parsed.packages:
        try:
            report = analyzer(parsed.ecosystem, name, version)
        except Exception as exc:  # backend unavailable: fail closed
            print(f"PackageSentinel gate: analysis failed for {name}: "
                  f"{type(exc).__name__}; install blocked (fail closed)", file=sys.stderr)
            return EXIT_ERROR
        decision = str(report.get("decision", "INCOMPLETE")).upper()
        decisions.append(decision)
        print(f"PackageSentinel: {name}@{version or 'latest'} -> {decision} "
              f"(basis: {report.get('verdict_basis', 'unknown')}, "
              f"score: {report.get('risk_score', '?')})")
    if "BLOCK" in decisions:
        print("PackageSentinel gate: BLOCK - install prevented", file=sys.stderr)
        return EXIT_BLOCK
    if any(d in ("REVIEW", "INCOMPLETE") for d in decisions):
        if env.get("PACKAGESENTINEL_ALLOW_REVIEW") != "1":
            print("PackageSentinel gate: REVIEW/INCOMPLETE - install prevented "
                  "(set PACKAGESENTINEL_ALLOW_REVIEW=1 to override explicitly)",
                  file=sys.stderr)
            return EXIT_REVIEW
        print("PackageSentinel gate: REVIEW overridden by PACKAGESENTINEL_ALLOW_REVIEW=1")
    child_env = dict(env, PACKAGESENTINEL_GATE_ACTIVE="1")
    return executor(tool, list(argv), child_env)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if not argv:
        print("usage: python -m packagesentinel.gate <tool> <args...>", file=sys.stderr)
        return EXIT_ERROR
    return run_gate(argv[0], argv[1:])


if __name__ == "__main__":
    raise SystemExit(main())
