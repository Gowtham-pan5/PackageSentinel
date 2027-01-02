from __future__ import annotations

import asyncio
import hashlib
import json
import os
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
from packagesentinel.sandbox.offline_runner import (
    FailureReason,
    OfflineSandboxRunner,
    probe_sandbox_capabilities,
)
from packagesentinel.analysis.advisory import AdvisoryResult, check_advisory
from packagesentinel.analysis.archive import read_archive_text_with_stats
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.analysis.diff import compare_findings, dependency_diff
from packagesentinel.analysis.risk import calculate_risk, verdict_basis
from packagesentinel.analysis.dependency_scan import scan_dependencies
from packagesentinel.storage.db import EvidenceStore


def _runtime_findings(runtime: dict) -> list[Finding]:
    from typing import Literal, cast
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
            rule_id=f"PS-EBPF-{event_type}", title=title, severity=cast(Literal["critical", "high", "medium", "low", "info"], severity), confidence="medium",
            description=description, potential_impact=impact,
            file_path=f"runtime:{process}", line_number=None,
            code_snippet=f"eBPF event={event_type}; process={process}; target={target}; count={count}",
            introduced_in_candidate=True, source="runtime", score=score,
        ))
    return findings


def _advisory_findings(result: AdvisoryResult) -> list[Finding]:
    findings: list[Finding] = []
    for advisory in result.malicious_advisories:
        findings.append(Finding(
            rule_id="PS-ADVISORY-MALICIOUS",
            title=f"Known malicious release ({advisory.id})",
            severity="critical", confidence="high",
            description=(
                f"{result.package} {result.version} is listed as a malicious/compromised "
                f"release in advisory {advisory.id} (source: {advisory.source}). "
                f"{advisory.summary} The artifact was not downloaded or executed."
            ),
            potential_impact="Installing or importing this release may execute attacker-controlled code and steal credentials.",
            file_path=f"advisory:{advisory.id}", line_number=None,
            code_snippet=f"https://osv.dev/vulnerability/{advisory.id}",
            introduced_in_candidate=True, source="metadata", score=100,
        ))
    return findings


def _plain_dependency_count(artifact) -> int:
    if artifact is None:
        return 0
    plain = (artifact.metadata or {}).get("plain_dependency_names")
    if plain is not None:
        return len(plain)
    return len(artifact.dependencies or {})


def _resolve_dependency_graph(ecosystem: str, package: str, version: str) -> dict:
    """Transitive resolution for completeness + inventory. Never raises:
    failure is incomplete evidence, not a clean tree."""
    if os.environ.get("PACKAGESENTINEL_RESOLVE_DEPS", "true").lower() in ("0", "false", "no"):
        return {"status": "not_run", "node_count": 0, "nodes": [], "errors": ["disabled by PACKAGESENTINEL_RESOLVE_DEPS"], "conflicts": [], "warnings": []}
    spec = f"{package}=={version}" if ecosystem == "pypi" else f"{package}@{version}"
    try:
        from packagesentinel.analyzer.dependency_resolver import TransitiveDependencyResolver
        result = asyncio.run(asyncio.wait_for(
            TransitiveDependencyResolver().resolve(spec, ecosystem=ecosystem), timeout=90))
        nodes = sorted(result.all_packages, key=lambda n: (n.depth, n.name))
        return {
            "status": result.status.value, "root": result.root, "ecosystem": ecosystem,
            "node_count": len(nodes),
            "nodes": [{"name": n.name, "version": n.version, "depth": n.depth,
                       "parents": sorted(n.parents),
                       "dependencies": n.dependencies, "peer_dependencies": n.peer_dependencies,
                       "optional": n.optional} for n in nodes],
            "errors": result.errors, "conflicts": result.conflicts,
            "warnings": result.warnings, "peer_dependencies": result.peer_dependencies,
        }
    except Exception as exc:  # resolution failure = incomplete, fail closed
        return {"status": "incomplete", "node_count": 0, "nodes": [],
                "errors": [f"dependency resolution failed: {type(exc).__name__}: {exc}"],
                "conflicts": [], "warnings": []}



def _dependency_coverage(graph: dict, scan: dict | None = None) -> dict:
    """Explicit dependency-analysis coverage. Resolving/inventorying a
    dependency is NOT scanning it. Without a per-node scan result this
    reports inventory_only with analyzed_nodes=0; with one, status comes
    from real per-node outcomes (fully_analyzed only when every resolved
    dependency was ANALYZED)."""
    nodes = graph.get("nodes") or []
    deps = [n for n in nodes if int(n.get("depth", 0)) > 0]
    direct = sum(1 for n in deps if int(n.get("depth", 0)) == 1)
    transitive = len(deps) - direct
    scan_nodes = (scan or {}).get("nodes") or []
    analyzed = sum(1 for n in scan_nodes if n.get("status") == "ANALYZED")
    resolution = graph.get("status", "unknown")
    if resolution == "not_run":
        status = "analysis_unavailable"
        explanation = "Dependency resolution did not run; coverage is unknown."
    elif resolution != "complete":
        status = "resolution_failed"
        explanation = ("Dependency resolution was incomplete (errors/conflicts); "
                       "the tree below is partial.")
    elif not deps:
        status = "fully_analyzed"
        explanation = "Resolution completed; the package has no dependencies to scan."
    elif scan is not None and scan.get("enabled") and analyzed >= len(deps):
        status = "fully_analyzed"
        explanation = "Every resolved dependency was individually static-analysed."
    elif analyzed > 0:
        status = "partially_analyzed"
        explanation = (f"{analyzed}/{len(deps)} resolved dependencies were individually "
                       "static-analysed; the rest failed, were unavailable, or "
                       "exceeded the scan bound.")
    else:
        status = "inventory_only"
        explanation = ("Dependencies were resolved and inventoried only; no "
                       "dependency release was individually static-analysed.")
    return {
        "status": status,
        "resolution_status": resolution,
        "direct_dependencies": direct,
        "transitive_dependencies": transitive,
        "total_dependencies": len(deps),
        "analyzed_nodes": analyzed,
        "inventory_nodes": len(deps),
        "individual_dependency_scan": bool(scan and scan.get("enabled") and analyzed > 0),
        "scan_enabled": bool(scan and scan.get("enabled")),
        "scan_max_nodes": (scan or {}).get("max_nodes"),
        "nodes": scan_nodes,
        "errors": graph.get("errors") or [],
        "conflicts": graph.get("conflicts") or [],
        "explanation": explanation,
    }


def _ml_assessment(candidate_files, findings, runtime_events, dependency_count) -> dict:
    """Demo-model probability as advisory evidence only. The bundled model is
    trained on synthetic fixtures (see models/model_card.json), so it may
    escalate ALLOW -> REVIEW but never BLOCK or ALLOW by itself."""
    try:
        from packagesentinel.ml.detector import CalibratedMalwareDetector
        from packagesentinel.ml.features import extract_features
        model_path = Path(__file__).resolve().parents[2] / "models" / "calibrated_rf_v1.joblib"
        if not model_path.exists():
            return {"status": "model_not_found", "used_for_decision": False}
        features = extract_features(files=candidate_files, findings=findings,
                                    runtime_events=runtime_events,
                                    dependency_count=dependency_count)
        detector = CalibratedMalwareDetector(model_path)
        pred = detector.predict(features)
        return {
            "status": "scored", "probability": pred.calibrated_probability,
            "confidence_interval": [pred.confidence_interval_low, pred.confidence_interval_high],
            "top_contributing_features": pred.top_contributing_features,
            "missing_features": pred.missing_features, "features": features,
            "training_data_label": detector.model_card.get("training_data_label", "unknown"),
            "used_for_decision": "escalate_allow_to_review_only",
        }
    except Exception as exc:
        return {"status": "unavailable", "error": f"{type(exc).__name__}: {exc}", "used_for_decision": False}


class AnalysisEngine:
    def __init__(self):
        settings.ensure_dirs()
        self.store = EvidenceStore(settings.data_dir / "evidence.sqlite3")
        self.sandbox = SandboxRunner(settings.docker_image)
        # One eBPF session per dedicated worker: serialize the two release runs and avoid cross-job telemetry.
        self._sandbox_lock = threading.Lock()

    def analyze(self, request: AnalyzeRequest) -> dict:
        # Known-malicious check first for pinned versions: a compromised
        # release may already be removed from the registry, so resolving it
        # would 404 before we could BLOCK it. Never download it.
        if request.version:
            advisory = check_advisory(request.ecosystem, request.package, request.version)
            if advisory.is_known_malicious:
                return self._advisory_block_report(request, advisory, previous_version=None)
        # Registry archives are kept only for the duration of one analysis job.
        with tempfile.TemporaryDirectory(prefix="job-", dir=settings.artifacts_dir) as temp_dir:
            return self._analyze_with_artifact_dir(request, Path(temp_dir))

    def _finalize_report(self, report: dict) -> dict:
        pdf_path = settings.reports_dir / report["pdf_filename"]
        create_pdf_report(report, pdf_path)
        json_path = settings.reports_dir / f"{report['report_id']}.json"
        json_path.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
        report["pdf_filename"] = pdf_path.name
        self.store.save(report)
        return report

    def _advisory_block_report(self, request: AnalyzeRequest, advisory: AdvisoryResult,
                               previous_version: str | None) -> dict:
        report_id = uuid4().hex[:12]
        findings = _advisory_findings(advisory)
        completeness = {
            "candidate_artifact_verified": False,
            "previous_artifact_verified": False,
            "candidate_sandbox_completed": False,
            "previous_sandbox_completed": False,
            "ebpf_candidate": False,
            "ebpf_previous": False,
            "dependency_tree_complete": False,
            "static_archive_inspection_complete": False,
            "sandbox_requested": bool(request.run_sandbox and settings.enable_sandbox),
            "advisory_checked": advisory.checked,
            "missing_evidence": ["advisory_block_no_artifact_downloaded"],
            "score_type": "advisory BLOCK; artifact not downloaded or executed",
        }
        limitations = [
            "Blocked from advisory evidence before download; the artifact was not downloaded, installed, imported, or executed.",
            "Static/sandbox analysis was not run on a known-malicious release.",
        ]
        if advisory.error:
            limitations.append(advisory.error)
        report = {
            "report_id": report_id,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "ecosystem": request.ecosystem,
            "package": request.package,
            "previous_version": previous_version,
            "candidate_version": advisory.version,
            "previous_sha256": None,
            "candidate_sha256": None,
            "hash_verification": {"candidate": False, "previous": False},
            "decision": "BLOCK",
            **verdict_basis(
                "BLOCK", 100, False,
                advisory_malicious=True,
                advisory_ids=[a.id for a in advisory.malicious_advisories],
                ml={"status": "not_run_advisory_block"},
                dependency_coverage_status="analysis_unavailable"),
            "risk_score": 100,
            "risk_label": "HIGH",
            "analysis_complete": False,
            "completeness": completeness,
            "dependency_changes": {"added": {}, "removed": {}, "changed": {},
                                   "previous_count": 0, "candidate_count": 0,
                                   "coverage": "not-collected-advisory-block"},
            "dependency_coverage": _dependency_coverage({"status": "not_run", "nodes": []}),
            "static_summary": {"candidate": {"files_inspected": 0, "lines_inspected": 0, "finding_counts": {}},
                               "previous": {"files_inspected": 0, "lines_inspected": 0, "finding_counts": {}},
                               "candidate_archive_warnings": [], "previous_archive_warnings": []},
            "findings": [item.model_dump() for item in findings],
            "runtime": {"previous_status": "not_run", "candidate_status": "not_run",
                        "previous_ebpf_status": "not_run", "candidate_ebpf_status": "not_run",
                        "new_events": [], "new_event_counts": {}},
            "sandbox_runs": {"previous": {"status": "not_run", "ebpf_status": "not_run", "events": []},
                             "candidate": {"status": "not_run", "ebpf_status": "not_run", "events": []}},
            "advisory": {"candidate": advisory.to_dict(), "previous": None},
            "score_breakdown": {"PS-ADVISORY-MALICIOUS": {"contribution": 100}},
            "ml": {"status": "not_run_advisory_block", "used_for_decision": False},
            "summary": (
                f"BLOCKED {request.ecosystem} package {request.package}@{advisory.version}: "
                "known malicious/compromised release per advisory "
                + ", ".join(a.id for a in advisory.malicious_advisories)
                + ". Artifact was not downloaded or executed."
            ),
            "limitations": limitations,
            "pdf_filename": f"PackageSentinel_{request.ecosystem}_{re.sub(r'[^A-Za-z0-9._-]+', '_', request.package)}_{advisory.version}_{report_id}.pdf",
        }
        return self._finalize_report(report)

    def _run_sandbox_with_fallback(self, ecosystem: str, artifact_path: Path, artifact_root: Path) -> dict:
        """Run the primary Docker sandbox; if unavailable on POSIX, fall back to
        bubblewrap via OfflineSandboxRunner when usable. Missing eBPF telemetry
        stays explicitly marked incomplete (never treated as evidence of safety)."""
        primary = self.sandbox.run_install(ecosystem, artifact_path)
        if primary.get("status") != "not_run" or os.name != "posix":
            return primary
        caps = probe_sandbox_capabilities()
        if not caps.get("bwrap_usable"):
            return {**primary, "sandbox_capabilities": caps}
        import sys as _sys
        wheelhouse_dir = artifact_root / "wheelhouse"
        wheelhouse_dir.mkdir(parents=True, exist_ok=True)
        job_id = uuid4().hex[:10]
        res = OfflineSandboxRunner(wheelhouse_dir=wheelhouse_dir, timeout_sec=60).run_isolated_install(
            package_wheel_or_sdist=artifact_path,
            job_id=job_id,
            cgroup_name=f"engine-{job_id}",
            venv_python=Path(_sys.executable),
            ecosystem=ecosystem,
        )
        if res.failure_reason == FailureReason.SANDBOX_TIMEOUT:
            status = "timeout"
        elif res.install_succeeded:
            status = "completed"
        else:
            status = "failed_or_incomplete"
        return {
            "status": status,
            "backend": res.isolation_level or "bubblewrap",
            "isolation_level": res.isolation_level,
            "exit_code": res.exit_code,
            "duration_seconds": res.duration_seconds,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "ebpf_status": "unavailable_in_bwrap_fallback",
            "events": [],
            "event_counts": {},
            "filesystem_activity": res.filesystem_activity,
            "observed_telemetry": res.observed_telemetry,
            "unavailable_telemetry": res.unavailable_telemetry,
            "evidence_completeness": res.evidence_completeness,
            "network_mode": "none",
            "failure_reason": res.failure_reason.value,
            "fallback_from": primary.get("reason", "docker_unavailable"),
            "sandbox_capabilities": caps,
        }

    def _analyze_with_artifact_dir(self, request: AnalyzeRequest, artifact_root: Path) -> dict:
        pair = pair_releases(RegistryCollector().resolve(request.ecosystem, request.package, request.version))
        candidate_advisory = check_advisory(
            request.ecosystem, request.package, pair.candidate.version)
        if candidate_advisory.is_known_malicious:
            return self._advisory_block_report(
                request, candidate_advisory,
                previous_version=pair.previous.version if pair.previous else None)
        previous_advisory = (
            check_advisory(request.ecosystem, request.package, pair.previous.version)
            if pair.previous else None
        )
        cand = download_artifact(pair.candidate, artifact_root / request.ecosystem,
                                 settings.max_archive_bytes, settings.request_timeout)
        prev = None
        if pair.previous:
            prev = download_artifact(pair.previous, artifact_root / request.ecosystem,
                                     settings.max_archive_bytes, settings.request_timeout)

        candidate_files, candidate_archive_warnings, candidate_archive_stats = read_archive_text_with_stats(str(cand.local_path))
        candidate_findings, candidate_stats = analyze_files(candidate_files, request.ecosystem)
        previous_findings: list[Finding] = []
        previous_stats = {"files_inspected": 0, "lines_inspected": 0, "finding_counts": {}}
        previous_archive_warnings: list[str] = []
        previous_archive_stats: dict = {}
        if prev:
            previous_files, previous_archive_warnings, previous_archive_stats = read_archive_text_with_stats(str(prev.local_path))
            previous_findings, previous_stats = analyze_files(previous_files, request.ecosystem)
        introduced_findings, persistent_findings = compare_findings(previous_findings, candidate_findings)

        previous_runtime = None
        candidate_runtime = None
        sandbox_requested = bool(request.run_sandbox and settings.enable_sandbox)
        if sandbox_requested:
            with self._sandbox_lock:
                if prev and prev.local_path:
                    previous_runtime = self._run_sandbox_with_fallback(request.ecosystem, prev.local_path, artifact_root)
                if cand.local_path:
                    candidate_runtime = self._run_sandbox_with_fallback(request.ecosystem, cand.local_path, artifact_root)
        else:
            previous_runtime = {"status": "not_run", "ebpf_status": "not_run", "events": []}
            candidate_runtime = {"status": "not_run", "ebpf_status": "not_run", "events": []}
        runtime = runtime_delta(previous_runtime, candidate_runtime)
        runtime_findings = _runtime_findings(runtime)
        # Score every candidate finding (persistent ones at reduced weight
        # inside calculate_risk); report introduced + persistent high/critical
        # evidence so reports stay readable for large packages.
        all_findings = introduced_findings + persistent_findings + runtime_findings
        findings = introduced_findings + [f for f in persistent_findings if f.severity in ("critical", "high")] + runtime_findings

        dependencies = dependency_diff(
            pair.previous.dependencies if pair.previous else {}, pair.candidate.dependencies
        )
        dependency_graph = _resolve_dependency_graph(request.ecosystem, request.package, cand.version)
        # Per-dependency static analysis (bounded, advisory-first, never
        # executes dependency code). Failures stay ANALYSIS_FAILED and
        # keep coverage incomplete, so ALLOW remains impossible.
        dep_scan = scan_dependencies(
            request.ecosystem, dependency_graph, artifact_root,
            timeout=settings.request_timeout)
        dep_findings = dep_scan.pop("findings", [])
        if dep_findings:
            all_findings = all_findings + dep_findings
            findings = findings + [f for f in dep_findings
                                   if f.severity in ("critical", "high")]
        coverage = _dependency_coverage(dependency_graph, dep_scan)
        dependencies = {**dependencies, "transitive_graph": dependency_graph,
                        "coverage": "direct diff + transitive resolution + bounded "
                                    "per-dependency static analysis "
                                    f"(status={coverage['status']}, "
                                    f"analyzed={coverage['analyzed_nodes']}/"
                                    f"{coverage['total_dependencies']})",
                        "dependency_coverage": coverage}
        # ALLOW requires dependency evidence to be complete, not merely
        # resolved: inventory_only / resolution_failed / unavailable all
        # keep dependency_tree_complete False, so calculate_risk can
        # never return ALLOW for a package with unscanned dependencies.
        dependency_tree_complete = coverage["status"] == "fully_analyzed"
        completeness = {
            "candidate_artifact_verified": bool(cand.hash_verified),
            "previous_artifact_verified": bool(prev and prev.hash_verified),
            "candidate_sandbox_completed": (candidate_runtime or {}).get("status") == "completed",
            "previous_sandbox_completed": (previous_runtime or {}).get("status") == "completed",
            "ebpf_candidate": (candidate_runtime or {}).get("ebpf_status") == "completed",
            "ebpf_previous": (previous_runtime or {}).get("ebpf_status") == "completed",
            "dependency_tree_complete": dependency_tree_complete,
            "dependency_resolution_complete": dependency_graph["status"] == "complete",
            "dependency_coverage_status": coverage["status"],
            "static_archive_inspection_complete": not candidate_archive_warnings and not previous_archive_warnings,
            "sandbox_requested": sandbox_requested,
            "advisory_checked": candidate_advisory.checked,
        }
        risk = calculate_risk(all_findings, runtime, completeness)
        ml = _ml_assessment(candidate_files, all_findings,
                            (candidate_runtime or {}).get("events") or None,
                            dependency_graph["node_count"])
        if risk["decision"] == "ALLOW" and ml.get("probability", 0) >= 0.65:
            risk = {**risk, "decision": "REVIEW"}
            ml["escalated_allow_to_review"] = True
        if risk["decision"] == "ALLOW" and not candidate_advisory.checked:
            # Advisory check failure fails open to REVIEW, never silent ALLOW.
            risk = {**risk, "decision": "REVIEW"}
        report_id = uuid4().hex[:12]
        limitations = [
            "Static indicators are heuristic evidence, not proof that a package is malicious.",
            "Dependency coverage is explicit in dependency_coverage: per-dependency static analysis is bounded and failures/unavailable nodes keep coverage incomplete, so ALLOW requires every resolved dependency to be ANALYZED. Dependencies are never sandbox-executed individually.",
            "Sandbox installation is network-disabled and may fail when build dependencies or package dependencies are not preloaded. A failed or incomplete run is not a clean verdict.",
            "eBPF telemetry is collected on the dedicated Linux worker host. The trace records syscall metadata, not file contents or network payloads.",
            "This prototype performs sandbox installation testing only. It deliberately does not execute package installers on the developer's Windows host.",
            "The heuristic risk score is not a calibrated probability. The bundled Random Forest is a demo model trained on synthetic fixtures only (models/model_card.json); its probability is advisory evidence and can only escalate ALLOW to REVIEW.",
        ]
        if not completeness["ebpf_candidate"] or not completeness["ebpf_previous"]:
            limitations.append("eBPF did not complete for both releases; runtime visibility is incomplete.")
        if not completeness["previous_artifact_verified"]:
            limitations.append("No valid immediate predecessor artifact was available; version-difference confidence is limited.")
        if candidate_advisory.error:
            limitations.append(candidate_advisory.error + " Advisory status is unknown; treat this verdict as REVIEW-grade evidence.")
        elif candidate_advisory.advisories:
            limitations.append(
                "Candidate has non-malicious advisories: "
                + ", ".join(a.id for a in candidate_advisory.advisories))
        if previous_advisory is not None and previous_advisory.is_known_malicious:
            limitations.append(
                "Predecessor release is itself listed as malicious/compromised ("
                + ", ".join(a.id for a in previous_advisory.malicious_advisories)
                + "); N vs N-1 diff confidence is limited.")
        if candidate_archive_warnings or previous_archive_warnings:
            limitations.extend(candidate_archive_warnings + previous_archive_warnings)

        basis = verdict_basis(
            risk["decision"], risk["risk_score"], risk["analysis_complete"],
            risk["missing_evidence"], ml=ml,
            dependency_coverage_status=coverage["status"])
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
            **basis,
            "risk_score": risk["risk_score"],
            "risk_label": risk["risk_label"],
            "analysis_complete": risk["analysis_complete"],
            "completeness": {**completeness, "missing_evidence": risk["missing_evidence"], "score_type": risk["score_type"]},
            "dependency_changes": dependencies,
            "dependency_coverage": coverage,
            "static_summary": {"candidate": candidate_stats, "previous": previous_stats,
                               "candidate_archive_warnings": candidate_archive_warnings,
                               "previous_archive_warnings": previous_archive_warnings,
                               "candidate_archive_stats": candidate_archive_stats,
                               "previous_archive_stats": previous_archive_stats,
                               "introduced_findings": len(introduced_findings),
                               "persistent_findings": len(persistent_findings)},
            "findings": [item.model_dump() for item in findings],
            "runtime": runtime,
            "sandbox_runs": {"previous": previous_runtime, "candidate": candidate_runtime},
            "advisory": {"candidate": candidate_advisory.to_dict(),
                         "previous": previous_advisory.to_dict() if previous_advisory else None},
            "score_breakdown": risk.get("score_breakdown", {}),
            "ml": ml,
            "summary": summary,
            "limitations": limitations,
            "pdf_filename": f"PackageSentinel_{request.ecosystem}_{re.sub(r'[^A-Za-z0-9._-]+', '_', request.package)}_{cand.version}_{report_id}.pdf",
        }
        return self._finalize_report(report)
