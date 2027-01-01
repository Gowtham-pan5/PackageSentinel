#!/usr/bin/env python3
"""PackageSentinel defensive demo: static wheel inspection + gated baseline test.

Candidate wheels are inspected as ZIP data only: never imported or executed.
Known compromised versions are blocked before pip is called.
"""
from __future__ import annotations
import argparse, ast, hashlib, json, os, re, subprocess, sys, tempfile, venv, zipfile
from datetime import datetime, timezone
from pathlib import Path

PACKAGE = "durabletask"
KNOWN_BAD = {"1.4.1", "1.4.2", "1.4.3"}
KNOWN_CLEAN_BASELINE = "1.4.0"
INDICATORS = (
    "check.git-service.com", "rope.pyz", "urllib.request",
    "urlretrieve", "subprocess.Popen", "start_new_session",
)

def report_file():
    Path("reports").mkdir(exist_ok=True)
    return Path("reports") / f"report-{datetime.now().strftime('%Y%m%d-%H%M%S-%f')}.json"

def inspect_wheel(path: Path):
    findings, count = [], 0
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    with zipfile.ZipFile(path) as archive:
        for name in archive.namelist():
            if not name.startswith("durabletask/") or not name.endswith(".py"):
                continue
            count += 1
            source = archive.read(name).decode("utf-8", "replace")
            for indicator in INDICATORS:
                if indicator.casefold() in source.casefold():
                    findings.append({"file": name, "indicator": indicator})
            try:
                ast.parse(source, filename=name)
            except SyntaxError as exc:
                findings.append({"file": name, "indicator": f"parse warning: {exc}"})
    return {"wheel_path": str(path), "sha256": digest,
            "python_files_examined": count, "static_findings": findings}

def verdict_for(version, static_result=None):
    if version in KNOWN_BAD:
        return "BLOCK", "Exact version is listed as compromised in PYSEC-2026-207 / MAL-2026-4174."
    if static_result and static_result["static_findings"]:
        return "REVIEW", "Static indicators or parse warnings require analyst review."
    if version == KNOWN_CLEAN_BASELINE:
        return "NOT MALICIOUS (NO KNOWN INDICATORS)", (
            "Known-clean comparison baseline; this is not proof of absolute safety."
        )
    return "REVIEW", "Version is outside this demo's explicit trust policy."

def save(record):
    destination = report_file()
    destination.write_text(json.dumps(record, indent=2), encoding="utf-8")
    print(f"Evidence report: {destination}")

def display(verdict, reason):
    print(f"\n[PackageSentinel] RISK LEVEL: {verdict}\nReason: {reason}\n")

def install_gate(spec, execute_clean):
    match = re.fullmatch(r"([A-Za-z0-9_.-]+)==([A-Za-z0-9_.+-]+)", spec)
    if not match:
        raise SystemExit("Use an exact pin, e.g. durabletask==1.4.0")
    package, version = match.groups()
    if package.lower() != PACKAGE:
        display("REVIEW", "This demo policy only covers durabletask.")
        raise SystemExit(4)

    verdict, reason = verdict_for(version)
    display(verdict, reason)
    record = {
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "package": package, "version": version, "risk_level": verdict,
        "reason": reason, "dynamic_test": "not run",
    }

    if verdict == "BLOCK":
        record["decision"] = "BLOCKED; pip was not invoked"
        save(record)
        raise SystemExit(3)
    if verdict == "REVIEW":
        record["decision"] = "HELD; analyst review required; pip was not invoked"
        save(record)
        raise SystemExit(4)
    if not execute_clean:
        record["decision"] = "DRY RUN; no installation attempted"
        save(record)
        return
    if version != KNOWN_CLEAN_BASELINE:
        raise SystemExit("Dynamic test is restricted to the pinned 1.4.0 baseline.")

    # The only package installed by this demo is the known-clean baseline,
    # inside a disposable venv. Candidate releases are never imported.
    with tempfile.TemporaryDirectory(prefix="packagesentinel-") as tmp:
        envdir = Path(tmp) / "venv"
        venv.EnvBuilder(with_pip=True).create(envdir)
        pip = envdir / ("Scripts/pip.exe" if os.name == "nt" else "bin/pip")
        install = subprocess.run(
            [str(pip), "install", "--disable-pip-version-check", "--no-input",
             f"{PACKAGE}=={KNOWN_CLEAN_BASELINE}"],
            text=True, capture_output=True, timeout=180
        )
        check = subprocess.run([str(pip), "check"], text=True,
                               capture_output=True, timeout=60)
        record["dynamic_test"] = {
            "temporary_venv_install_exit_code": install.returncode,
            "pip_check_exit_code": check.returncode,
            "stdout_tail": install.stdout[-1200:],
            "stderr_tail": install.stderr[-1200:],
            "scope": "install metadata and dependency consistency only; no import or payload execution",
        }
        record["decision"] = (
            "BASELINE TEST PASSED" if install.returncode == 0 and check.returncode == 0
            else "BASELINE TEST FAILED"
        )
        display(verdict, "Temporary clean-baseline install and pip check completed; not a proof of safety.")
    save(record)

def main():
    parser = argparse.ArgumentParser(prog="packagesentinel")
    commands = parser.add_subparsers(dest="command", required=True)
    install = commands.add_parser("install", help="policy-gated install command")
    install.add_argument("spec")
    install.add_argument("--execute-clean", action="store_true",
                         help="run only the 1.4.0 baseline test in a temporary venv")
    scan = commands.add_parser("scan-wheel", help="static inspect a local wheel without importing it")
    scan.add_argument("version")
    scan.add_argument("wheel", type=Path)
    args = parser.parse_args()

    if args.command == "install":
        install_gate(args.spec, args.execute_clean)
        return

    if not args.wheel.is_file():
        raise SystemExit(f"Wheel not found: {args.wheel}")
    static = inspect_wheel(args.wheel)
    verdict, reason = verdict_for(args.version, static)
    display(verdict, reason)
    save({
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "package": PACKAGE, "version": args.version, "risk_level": verdict,
        "reason": reason, **static,
        "dynamic_test": "not run; candidate archive was not imported or executed",
    })
    if verdict == "BLOCK":
        raise SystemExit(3)

if __name__ == "__main__":
    main()
