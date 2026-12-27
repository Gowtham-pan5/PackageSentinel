from __future__ import annotations

import re
from collections import Counter

from packagesentinel.models import Finding
from .archive import SourceFile


RULES = [
    {
        "id": "PS-PY-EXEC",
        "pattern": re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
        "title": "Dynamic code execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The code invokes a dynamic evaluation or execution primitive. This can run code assembled at runtime and makes static review harder.",
        "impact": "An attacker could execute a dynamically constructed payload if untrusted input reaches this call.",
        "score": 18,
    },
    {
        "id": "PS-PY-SUBPROCESS",
        "pattern": re.compile(r"\b(subprocess\.(Popen|run|call|check_output)|os\.system|os\.popen)\b"),
        "title": "Shell or child-process execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The package can launch operating-system commands or child processes. Context is required to distinguish legitimate tooling from abuse.",
        "impact": "Could execute additional programs, modify the host environment, or launch a second-stage payload.",
        "score": 16,
    },
    {
        "id": "PS-NODE-CHILD",
        "pattern": re.compile(r"(?:\bchild_process\.(exec|execSync|spawn|spawnSync|fork)\b|require\s*\(\s*['\"]child_process['\"]\s*\)\s*\.\s*(exec|execSync|spawn|spawnSync|fork)\b)"),
        "title": "Node.js child-process execution",
        "severity": "high",
        "confidence": "medium",
        "description": "The package invokes Node.js child-process APIs. Review the command, arguments, and data flow.",
        "impact": "Could launch shell commands or external utilities during installation or runtime.",
        "score": 16,
    },
    {
        "id": "PS-OBFUSCATION",
        "pattern": re.compile(r"\b(base64\.(b64decode|decodebytes)|atob)\s*\("),
        "title": "Encoded payload decoding",
        "severity": "medium",
        "confidence": "low",
        "description": "The code decodes Base64 or similar encoded data. This can be benign, but can also hide scripts or payloads from simple inspection.",
        "impact": "May reveal or execute a concealed payload when combined with dynamic execution.",
        "score": 9,
    },
    {
        "id": "PS-NETWORK",
        "pattern": re.compile(r"\b(socket\.connect|requests\.(get|post|put|delete)|urllib\.request|http\.request|fetch\s*\()"),
        "title": "Outbound network communication",
        "severity": "medium",
        "confidence": "low",
        "description": "The package contains an outbound network API call. Network use is common in legitimate packages; inspect the destination and trigger conditions.",
        "impact": "Could contact remote infrastructure, retrieve additional code, or transmit data.",
        "score": 8,
    },
    {
        "id": "PS-CREDENTIAL-PATH",
        "pattern": re.compile(r"(\.ssh|\.aws[/\\]credentials|\.npmrc|\.pypirc|id_rsa|credential|keychain|login data)", re.I),
        "title": "Potential credential or secret access",
        "severity": "critical",
        "confidence": "medium",
        "description": "The line references a common credential, private-key, or package-manager configuration location/name.",
        "impact": "If the code reads these locations and transmits the contents, developer or CI credentials could be exposed.",
        "score": 25,
    },
    {
        "id": "PS-ENV-READ",
        "pattern": re.compile(r"(process\.env|os\.environ|getenv\s*\()"),
        "title": "Environment-variable access",
        "severity": "low",
        "confidence": "low",
        "description": "The code accesses environment variables. This is widespread in legitimate software; review whether secrets are accessed or sent elsewhere.",
        "impact": "Could expose CI tokens or other secrets if combined with collection and network transfer.",
        "score": 4,
    },
]


def _finding(file_path: str, line_number: int, code: str, rule: dict) -> Finding:
    return Finding(
        rule_id=rule["id"], title=rule["title"], severity=rule["severity"],
        confidence=rule["confidence"], description=rule["description"],
        potential_impact=rule["impact"], file_path=file_path, line_number=line_number,
        code_snippet=code.strip()[:260], score=rule["score"], source="static",
    )


def analyze_files(files: list[SourceFile], ecosystem: str) -> tuple[list[Finding], dict]:
    findings: list[Finding] = []
    hooks: dict[str, str] = {}
    inspected_lines = 0
    for source in files:
        # npm lifecycle hooks are behavior indicators, not automatic proof of malware.
        if ecosystem == "npm" and source.path.endswith("package.json"):
            try:
                import json
                package_json = json.loads(source.text)
                scripts = package_json.get("scripts") or {}
                for hook in ("preinstall", "install", "postinstall", "prepare"):
                    if hook in scripts:
                        hooks[hook] = str(scripts[hook])[:300]
                        findings.append(Finding(
                            rule_id="PS-NPM-LIFECYCLE", title=f"npm {hook} lifecycle script",
                            severity="medium", confidence="high",
                            description=f"The package defines an npm {hook} script that can execute automatically during installation in normal npm workflows.",
                            potential_impact="The script can run commands during installation. PackageSentinel runs this only inside the isolated sandbox during analysis.",
                            file_path=source.path, line_number=None,
                            code_snippet=f'"{hook}": {scripts[hook]}', source="metadata", score=12,
                        ))
            except (ValueError, TypeError):
                pass
        for line_number, line in enumerate(source.text.splitlines(), start=1):
            inspected_lines += 1
            stripped = line.strip()
            if not stripped or stripped.startswith(("#", "//", "/*", "*")):
                continue
            for rule in RULES:
                if rule["pattern"].search(line):
                    findings.append(_finding(source.path, line_number, line, rule))
    # Avoid repeated duplicate indicators on the same source line/rule.
    unique: dict[tuple, Finding] = {}
    for item in findings:
        key = (item.rule_id, item.file_path, item.line_number, item.code_snippet)
        unique[key] = item
    result = list(unique.values())
    counts = dict(Counter(item.severity for item in result))
    return result, {"files_inspected": len(files), "lines_inspected": inspected_lines, "finding_counts": counts, "lifecycle_hooks": hooks}
