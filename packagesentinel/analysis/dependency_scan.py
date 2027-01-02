"""Per-dependency static analysis for resolved transitive nodes.

Each resolved dependency release is advisory-checked first (a known-malicious
node is never downloaded), then its artifact is fetched through the existing
registry collectors + guarded download (URL allowlist, digest verification,
size cap) and statically analysed in memory. Dependency code is NEVER
installed, imported, or executed here.

Per-node status is explicit and fail-closed:
  RESOLVED        - in the graph, scan not attempted yet / disabled
  INVENTORIED     - recorded but beyond the scan bound
  ANALYZED        - artifact fetched and static analysis completed
  ANALYSIS_FAILED - fetch/parse/analysis failed (never treated as safe)
  UNAVAILABLE     - advisory-known-malicious or no artifact available
"""
from __future__ import annotations

import os
from pathlib import Path

from packagesentinel.models import Finding
from packagesentinel.registry.common import download_artifact
from packagesentinel.registry_collector import RegistryCollector
from packagesentinel.analysis.advisory import check_advisory
from packagesentinel.analysis.archive import read_archive_text_with_stats
from packagesentinel.analysis.static_analyzer import analyze_files

DEFAULT_MAX_NODES = 50
DEFAULT_MAX_ARTIFACT_BYTES = 25 * 1024 * 1024


def scan_enabled() -> bool:
    return os.environ.get("PACKAGESENTINEL_SCAN_DEPS", "true").lower() not in ("0", "false", "no")


def scan_max_nodes() -> int:
    try:
        return max(0, int(os.environ.get("PACKAGESENTINEL_SCAN_DEPS_MAX_NODES", DEFAULT_MAX_NODES)))
    except ValueError:
        return DEFAULT_MAX_NODES


def _node_key(ecosystem: str, node: dict) -> str:
    sep = "@" if ecosystem == "npm" else "=="
    return f"{node['name']}{sep}{node['version']}"


def _ancestry(ecosystem: str, node: dict, by_key: dict[str, dict]) -> list[str]:
    """Parent chain root->...->node using resolver parent keys when present."""
    chain = [_node_key(ecosystem, node)]
    seen = {chain[0]}
    current = node
    while True:
        parents = [p for p in (current.get("parents") or []) if p not in seen]
        if not parents:
            break
        parent_key = sorted(parents)[0]
        chain.append(parent_key)
        seen.add(parent_key)
        next_node = by_key.get(parent_key)
        if next_node is None:
            break
        current = next_node
    return list(reversed(chain))


def scan_dependencies(
    ecosystem: str,
    graph: dict,
    artifact_root: Path,
    *,
    max_nodes: int | None = None,
    max_artifact_bytes: int = DEFAULT_MAX_ARTIFACT_BYTES,
    timeout: int = 25,
    enabled: bool | None = None,
    collector=None,
    advisory_check=None,
    downloader=None,
    analyzer=None,
    archive_reader=None,
) -> dict:
    """Statically analyse resolved dependency nodes (depth > 0), bounded.

    Injectable collaborators exist for tests; production defaults use the
    real registry collector, OSV advisory check, guarded download and the
    static analyzer. Returns {"enabled", "max_nodes", "nodes": [...],
    "findings": [Finding, ...], "analyzed", "failed", "unavailable",
    "inventoried"} where each node dict carries name/version/depth/
    direct/ancestry/status/findings_count/error/advisory ids.
    """
    if enabled is None:
        enabled = scan_enabled()
    if max_nodes is None:
        max_nodes = scan_max_nodes()
    collector = collector or RegistryCollector()
    advisory_check = advisory_check or check_advisory
    downloader = downloader or download_artifact
    analyzer = analyzer or analyze_files
    archive_reader = archive_reader or read_archive_text_with_stats

    all_nodes = graph.get("nodes") or []
    by_key = {_node_key(ecosystem, n): n for n in all_nodes}
    deps = sorted(
        (n for n in all_nodes if int(n.get("depth", 0)) > 0),
        key=lambda n: (int(n.get("depth", 0)), n["name"], n["version"]),
    )

    results: list[dict] = []
    findings: list[Finding] = []
    for index, node in enumerate(deps):
        record = {
            "name": node["name"],
            "version": node["version"],
            "depth": int(node.get("depth", 0)),
            "direct": int(node.get("depth", 0)) == 1,
            "ancestry": _ancestry(ecosystem, node, by_key),
            "status": "RESOLVED",
            "findings_count": 0,
            "advisory_ids": [],
            "error": None,
        }
        results.append(record)
        if not enabled:
            continue
        if index >= max_nodes:
            record["status"] = "INVENTORIED"
            record["error"] = f"beyond scan bound (max_nodes={max_nodes}); not analysed"
            continue
        # Advisory first: known-malicious nodes are never downloaded.
        try:
            advisory = advisory_check(ecosystem, node["name"], node["version"])
        except Exception as exc:  # advisory failure = unknown, fail closed
            record["status"] = "ANALYSIS_FAILED"
            record["error"] = f"advisory check failed: {type(exc).__name__}: {exc}"
            continue
        record["advisory_checked"] = bool(getattr(advisory, "checked", False))
        if getattr(advisory, "is_known_malicious", False):
            record["status"] = "UNAVAILABLE"
            record["advisory_ids"] = [a.id for a in advisory.malicious_advisories]
            record["error"] = "known malicious/compromised release; artifact not downloaded"
            for adv in advisory.malicious_advisories:
                findings.append(Finding(
                    rule_id="PS-ADVISORY-MALICIOUS-DEPENDENCY",
                    title=f"Known malicious dependency ({adv.id})",
                    severity="critical", confidence="high",
                    description=(
                        f"Dependency {node['name']} {node['version']} "
                        f"({' > '.join(record['ancestry'])}) is listed as a "
                        f"malicious/compromised release in advisory {adv.id}. "
                        "The artifact was not downloaded or executed."),
                    potential_impact="Installing this dependency may execute attacker-controlled code.",
                    file_path=f"dependency:{node['name']}@{node['version']}",
                    line_number=None,
                    code_snippet=f"https://osv.dev/vulnerability/{adv.id}",
                    introduced_in_candidate=True, source="metadata", score=100,
                ))
            record["findings_count"] = len(record["advisory_ids"])
            continue
        try:
            pair = collector.resolve(ecosystem, node["name"], node["version"])
            artifact = pair.candidate
            if artifact.version != node["version"]:
                raise ValueError(
                    f"registry returned {artifact.version}, expected {node['version']}; refusing substitution")
            dest = Path(artifact_root) / "dependencies" / f"{index}-{node['name'].replace('/', '-')}"
            downloaded = downloader(artifact, dest, max_artifact_bytes, timeout)
            if not downloaded.local_path:
                record["status"] = "UNAVAILABLE"
                record["error"] = "artifact download produced no local file"
                continue
            files, warnings, _stats = archive_reader(str(downloaded.local_path))
            node_findings, _summary = analyzer(files, ecosystem)
            for finding in node_findings:
                finding.file_path = f"dependency:{node['name']}@{node['version']}/{finding.file_path}"
                # Absolute per-dependency findings are not an N vs N-1 diff:
                # score them as persistent evidence (capped, low weight) so
                # a large clean tree (e.g. express, 70 deps) cannot saturate
                # to BLOCK from ordinary library code. Advisory-malicious
                # dependency findings above remain introduced/critical.
                finding.introduced_in_candidate = False
                findings.append(finding)
            record["status"] = "ANALYZED"
            record["findings_count"] = len(node_findings)
            record["hash_verified"] = bool(getattr(downloaded, "hash_verified", False))
            if warnings:
                record["archive_warnings"] = list(warnings)
        except Exception as exc:
            record["status"] = "ANALYSIS_FAILED"
            record["error"] = f"{type(exc).__name__}: {exc}"

    counts = {s: sum(1 for r in results if r["status"] == s)
              for s in ("RESOLVED", "INVENTORIED", "ANALYZED", "ANALYSIS_FAILED", "UNAVAILABLE")}
    return {
        "enabled": bool(enabled),
        "max_nodes": max_nodes,
        "nodes": results,
        "findings": findings,
        "analyzed": counts["ANALYZED"],
        "failed": counts["ANALYSIS_FAILED"],
        "unavailable": counts["UNAVAILABLE"],
        "inventoried": counts["INVENTORIED"] + counts["RESOLVED"],
    }
