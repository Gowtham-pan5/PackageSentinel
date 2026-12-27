from __future__ import annotations

import hashlib
import json
import re
import threading
import tempfile
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from uuid import uuid4

from packagesentinel.config import settings
from packagesentinel.models import AnalyzeRequest, Finding
from packagesentinel.registry.base import ReleaseArtifact
from packagesentinel.registry.common import download_artifact
from packagesentinel.registry_collector import RegistryCollector
from packagesentinel.version_pairer import pair_releases
from packagesentinel.reporting.pdf_report import create_pdf_report
from packagesentinel.sandbox.runner import SandboxRunner, runtime_delta
from packagesentinel.analysis.archive import read_archive_text
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.analysis.diff import compare_findings, dependency_diff
from packagesentinel.analysis.risk import calculate_risk
from packagesentinel.storage.db import EvidenceStore


def _runtime_findings(runtime: dict) -> list[Finding]:
    findings: list[Finding] = []
    for item in runtime.get("new_events", []):
        event_type = item.get("event_type", "UNKNOWN")
        target = str(item.get("target", ""))
        process = str(item.get("process", ""))
        count = int(item.get("new_count", 1))
        low_target = target.lower()
        if event_type == "CONNECT":
            severity, score = "high", 15
            title = "New outbound connection attempt observed"
            description = "The candidate release made a connect() system call not observed in the previous release's sandbox run. The sandbox network is disabled, so this is an attempted connection, not proof that data was transmitted."
            impact = "Could indicate command-and-control, remote payload retrieval, telemetry, or legitimate network functionality. Investigate the destination in a controlled network-analysis setup."
        elif event_type == "EXECVE":
            severity, score = "medium", 9
            title = "New child-process execution observed"
            description = "The candidate release caused an additional process execution event during installation. Compare the executable and parent process with the previous release."
            impact = "Could run shell commands, helper tools, build steps, or a second-stage program."
        elif event_type == "UNLINKAT":
            severity, score = "medium", 8
            title = "New file deletion attempt observed"
            description = "The candidate release attempted to remove a file during the sandboxed installation."
            impact = "Could remove temporary build files or delete data; inspect the target path and surrounding behaviour."
        elif event_type == "OPENAT" and any(token in low_target for token in (".ssh", ".aws", ".npmrc", ".pypirc", "id_rsa", "credentials")):
            severity, score = "critical", 24
            title = "Potential secret-file access observed"
            description = "The candidate release attempted to open a path commonly associated with developer credentials or package-manager secrets. The event records a file-open attempt, not successful reading."
            impact = "Successful access could expose SSH keys, cloud credentials, registry tokens, or CI secrets."
        else:
            continue
        findings.append(Finding(
            rule_id=f"PS-EBPF-{event_type}", title=title, severity=severity, confidence="medium",
            description=description, potential_impact=impact,
            file_path=f"runtime:{process}", line_number=None,
            code_snippet=f"eBPF event={event_type}; process={process}; target={target}; count={count}",
            introduced_in_candidate=True, source="runtime", score=score,
        ))
    return findings


class AnalysisEngine:
    def __init__(self):
        settings.ensure_dirs()
        self.store = EvidenceStore(settings.data_dir / "evidence.sqlite3")
        self.sandbox = SandboxRunner(settings.docker_image)
        # One eBPF session per dedicated worker: serialize the two release runs and avoid cross-job telemetry.
        self._sandbox_lock = threading.Lock()

    def analyze(self, request: AnalyzeRequest) -> dict:
        # Registry archives are kept only for the duration of one analysis job.
        with tempfile.TemporaryDirectory(prefix="job-", dir=settings.artifacts_dir) as temp_dir:
            return self._analyze_with_artifact_dir(request, Path(temp_dir))

    def _analyze_with_artifact_dir(self, request: AnalyzeRequest, artifact_root: Path) -> dict:
        pair = pair_releases(RegistryCollector().resolve(request.ecosystem, request.package, request.version))
        cand = download_artifact(pair.candidate, artifact_root / request.ecosystem,
                                 settings.max_archive_bytes, settings.request_timeout)
        prev = None
        if pair.previous:
            prev = download_artifact(pair.previous, artifact_root / request.ecosystem,
                                     settings.max_archive_bytes, settings.request_timeout)

        candidate_files, candidate_archive_warnings = read_archive_text(str(cand.local_path))
        candidate_findings, candidate_stats = analyze_files(candidate_files, request.ecosystem)
        previous_findings: list[Finding] = []
        previous_stats = {"files_inspected": 0, "lines_inspected": 0, "finding_counts": {}}
        previous_archive_warnings: list[str] = []
        if prev:
            previous_files, previous_archive_warnings = read_archive_text(str(prev.local_path))
            previous_findings, previous_stats = analyze_files(previous_files, request.ecosystem)
        introduced_findings, persistent_findings = compare_findings(previous_findings, candidate_findings)

        previous_runtime = None
        candidate_runtime = None
        sandbox_requested = bool(request.run_sandbox and settings.enable_sandbox)
        if sandbox_requested:
            with self._sandbox_lock:
                if prev and prev.local_path:
                    previous_runtime = self.sandbox.run_install(request.ecosystem, prev.local_path)
                candidate_runtime = self.sandbox.run_install(request.ecosystem, cand.local_path)
        else:
            previous_runtime = {"status": "not_run", "ebpf_status": "not_run", "events": []}
            candidate_runtime = {"status": "not_run", "ebpf_status": "not_run", "events": []}
        runtime = runtime_delta(previous_runtime, candidate_runtime)
        runtime_findings = _runtime_findings(runtime)
        findings = introduced_findings + [f for f in persistent_findings if f.severity in ("critical", "high")] + runtime_findings

        dependencies = dependency_diff(
            pair.previous.dependencies if pair.previous else {}, pair.candidate.dependencies
        )
        # Direct dependency metadata is collected. Full recursive lockfile resolution is a future gate.
        dependency_tree_complete = len(cand.dependencies) == 0 and (not prev or len(prev.dependencies) == 0)
        completeness = {
            "candidate_artifact_verified": bool(cand.hash_verified),
            "previous_artifact_verified": bool(prev and prev.hash_verified),
            "candidate_sandbox_completed": (candidate_runtime or {}).get("status") == "completed",
            "previous_sandbox_completed": (previous_runtime or {}).get("status") == "completed",
            "ebpf_candidate": (candidate_runtime or {}).get("ebpf_status") == "completed",
            "ebpf_previous": (previous_runtime or {}).get("ebpf_status") == "completed",
            "dependency_tree_complete": dependency_tree_complete,
            "static_archive_inspection_complete": not candidate_archive_warnings and not previous_archive_warnings,
            "sandbox_requested": sandbox_requested,
        }
        risk = calculate_risk(findings, runtime, completeness)
        report_id = uuid4().hex[:12]
        limitations = [
            "Static indicators are heuristic evidence, not proof that a package is malicious.",
            "The current prototype collects direct dependency metadata but does not yet resolve and scan every transitive dependency from lockfiles; this forces Review when dependencies are present.",
            "Sandbox installation is network-disabled and may fail when build dependencies or package dependencies are not preloaded. A failed or incomplete run is not a clean verdict.",
            "eBPF telemetry is collected on the dedicated Linux worker host. The trace records syscall metadata, not file contents or network payloads.",
            "This prototype performs sandbox installation testing only. It deliberately does not execute package installers on the developer's Windows host.",
            "The heuristic risk score is not a calibrated probability and the Random Forest baseline is not yet trained.",
        ]
        if not completeness["ebpf_candidate"] or not completeness["ebpf_previous"]:
            limitations.append("eBPF did not complete for both releases; runtime visibility is incomplete.")
        if not completeness["previous_artifact_verified"]:
            limitations.append("No valid immediate predecessor artifact was available; version-difference confidence is limited.")
        if candidate_archive_warnings or previous_archive_warnings:
            limitations.extend(candidate_archive_warnings + previous_archive_warnings)

        summary = (
            f"Analysed {request.ecosystem} package {request.package}@{cand.version}. "
            f"Static analysis found {len(findings)} candidate indicators, including runtime evidence where available. "
            f"Decision: {risk['decision']} ({risk['risk_score']}/100)."
        )
        report = {
            "report_id": report_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "ecosystem": request.ecosystem,
            "package": request.package,
            "previous_version": prev.version if prev else None,
            "candidate_version": cand.version,
            "previous_sha256": prev.sha256 if prev else None,
            "candidate_sha256": cand.sha256,
            "hash_verification": {"candidate": bool(cand.hash_verified), "previous": bool(prev and prev.hash_verified)},
            "decision": risk["decision"],
            "risk_score": risk["risk_score"],
            "risk_label": risk["risk_label"],
            "analysis_complete": risk["analysis_complete"],
            "completeness": {**completeness, "missing_evidence": risk["missing_evidence"], "score_type": risk["score_type"]},
            "dependency_changes": dependencies,
            "static_summary": {"candidate": candidate_stats, "previous": previous_stats,
                               "candidate_archive_warnings": candidate_archive_warnings,
                               "previous_archive_warnings": previous_archive_warnings},
            "findings": [item.model_dump() for item in findings],
            "runtime": runtime,
            "sandbox_runs": {"previous": previous_runtime, "candidate": candidate_runtime},
            "summary": summary,
            "limitations": limitations,
            "pdf_filename": f"PackageSentinel_{request.ecosystem}_{re.sub(r'[^A-Za-z0-9._-]+', '_', request.package)}_{cand.version}_{report_id}.pdf",
        }
        pdf_path = settings.reports_dir / report["pdf_filename"]
        create_pdf_report(report, pdf_path)
        json_path = settings.reports_dir / f"{report_id}.json"
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        report["pdf_filename"] = pdf_path.name
        self.store.save(report)
        return report
