"""Transitive dependency resolution for PyPI and npm.

Design rules that matter for a security scanner:

* Never substitute a different release for an unavailable pin. A removed
  compromised version (e.g. durabletask==1.4.1) resolves to INCOMPLETE,
  never silently to the latest clean release.
* An npm spec must never be resolved against PyPI, or vice versa. The
  ecosystem is explicit in :meth:`TransitiveDependencyResolver.resolve`;
  the default remains PyPI for backward compatibility.
* Conflicts are reported, not hidden: if two requirements select
  incompatible versions of one PyPI package, both nodes are recorded and
  the result is INCOMPLETE. (npm legitimately nests multiple versions, so
  npm multi-version graphs are recorded without a conflict error.)
* Optional dependencies that cannot resolve are warnings, not failures.
  Peer dependencies are recorded, never auto-installed.
"""
from __future__ import annotations

import asyncio
import os
import sys
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple
from urllib.parse import quote, urljoin

import httpx
from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import InvalidSpecifier, SpecifierSet
from packaging.utils import canonicalize_name
from packaging.version import InvalidVersion, Version

from packagesentinel.analyzer.npm_semver import max_satisfying, parse_range, parse_version
from packagesentinel.registry.common import MAX_REDIRECTS, validate_registry_url


class ResolutionStatus(str, Enum):
    COMPLETE = "complete"
    INCOMPLETE = "incomplete"


@dataclass
class DependencyNode:
    name: str
    version: str
    depth: int
    parents: Set[str] = field(default_factory=set)
    dependencies: List[str] = field(default_factory=list)
    metadata: Dict[str, object] = field(default_factory=dict)
    ecosystem: str = "pypi"
    peer_dependencies: List[str] = field(default_factory=list)
    optional: bool = False

    @property
    def key(self) -> str:
        return f"{self.name}@{self.version}" if self.ecosystem == "npm" else f"{self.name}=={self.version}"


@dataclass
class DependencyGraphResult:
    root: str
    nodes: Dict[str, DependencyNode]
    status: ResolutionStatus
    errors: List[str] = field(default_factory=list)
    ecosystem: str = "pypi"
    warnings: List[str] = field(default_factory=list)
    peer_dependencies: Dict[str, List[str]] = field(default_factory=dict)
    conflicts: List[str] = field(default_factory=list)

    @property
    def all_packages(self) -> List[DependencyNode]:
        return list(self.nodes.values())


def parse_npm_spec(spec: str) -> Tuple[str, str]:
    """Split an npm spec into (name, range). Range defaults to ``latest``."""
    spec = spec.strip()
    if not spec:
        raise ValueError("Empty npm spec")
    if spec.startswith("@"):
        # @scope/name[@range]
        slash = spec.find("/")
        if slash == -1:
            raise ValueError(f"Invalid scoped npm spec: {spec}")
        at = spec.find("@", slash)
        if at == -1:
            return spec, "latest"
        return spec[:at], spec[at + 1:] or "latest"
    at = spec.find("@")
    if at == -1:
        return spec, "latest"
    return spec[:at], spec[at + 1:] or "latest"


class TransitiveDependencyResolver:
    def __init__(
        self,
        pypi_base_url: str = "https://pypi.org/pypi",
        npm_base_url: str = "https://registry.npmjs.org",
        max_depth: int = 12,
        max_packages: int = 500,
        concurrency: int = 10,
        python_version: Optional[str] = None,
        target_environment: Optional[Dict[str, str]] = None,
        transport: Optional[httpx.AsyncBaseTransport] = None,
    ) -> None:
        self.pypi_base_url = pypi_base_url.rstrip("/")
        self.npm_base_url = npm_base_url.rstrip("/")
        self.max_depth = max_depth
        self.max_packages = max_packages
        self._sem = asyncio.Semaphore(concurrency)
        self.python_version = python_version or f"{sys.version_info.major}.{sys.version_info.minor}"
        self.target_environment = dict(target_environment or {})
        self._transport = transport
        # Metadata caches live on the instance: resolving several specs, or
        # revisiting a package through many parents, fetches each document
        # at most once.
        self._json_cache: Dict[str, Dict] = {}
        self._cache_lock = asyncio.Lock()

    # -- HTTP plumbing -----------------------------------------------------

    def _client(self) -> httpx.AsyncClient:
        if self._transport is not None:
            return httpx.AsyncClient(transport=self._transport, follow_redirects=False)
        # trust_env=False: some environments export NO_PROXY values httpx
        # cannot parse (IPv6 literals), which would break every lookup.
        proxy = os.environ.get("HTTPS_PROXY") or os.environ.get("https_proxy")
        kwargs: Dict[str, object] = {"follow_redirects": False, "trust_env": False}
        ca_bundle = os.environ.get("SSL_CERT_FILE")
        if ca_bundle and Path(ca_bundle).exists():
            kwargs["verify"] = ca_bundle
        if proxy:
            kwargs["proxy"] = proxy
        return httpx.AsyncClient(**kwargs)  # type: ignore[arg-type]

    async def _fetch_json(self, client: httpx.AsyncClient, url: str, accept: Optional[str] = None) -> Dict:
        # Every URL -- initial and each redirect hop -- passes the same
        # allowlist guard as artifact downloads; registry metadata is
        # untrusted and must not steer us to internal addresses.
        # (Allowlist + literal-IP checks only; no DNS resolve-and-pin,
        # so rebinding of an allowlisted hostname remains a TOCTOU gap.)
        validate_registry_url(url)
        async with self._cache_lock:
            cached = self._json_cache.get(url)
        if cached is not None:
            return cached
        headers = {"Accept": accept} if accept else {}
        timeout = httpx.Timeout(20.0, connect=5.0)
        last_exc: Optional[Exception] = None
        for attempt in range(3):
            try:
                current = url
                for _hop in range(MAX_REDIRECTS + 1):
                    async with self._sem:
                        resp = await client.get(
                            current, timeout=timeout, headers=headers,
                            follow_redirects=False,
                        )
                    if resp.status_code not in (301, 302, 303, 307, 308):
                        break
                    location = resp.headers.get("Location")
                    if not location:
                        raise ValueError("registry redirect without Location header")
                    current = validate_registry_url(urljoin(current, location))
                else:
                    raise ValueError(f"too many registry redirects (>{MAX_REDIRECTS})")
                if resp.status_code in (429, 500, 502, 503, 504) and attempt < 2:
                    await asyncio.sleep(0.5 * (2 ** attempt))
                    continue
                resp.raise_for_status()
                if len(resp.content) > 20 * 1024 * 1024:
                    raise ValueError("registry JSON response exceeds 20 MiB cap")
                data = resp.json()
                break
            except (httpx.TimeoutException, httpx.TransportError) as exc:
                last_exc = exc
                if attempt == 2:
                    raise
                await asyncio.sleep(0.5 * (2 ** attempt))
        else:  # pragma: no cover - loop always breaks or raises
            raise RuntimeError(f"fetch failed for {url}: {last_exc}")
        async with self._cache_lock:
            self._json_cache[url] = data
        return data

    # -- shared helpers ----------------------------------------------------

    def _marker_environment(self, extra: str) -> Dict[str, str]:
        env = dict(default_environment())
        env.update(self.target_environment)
        env.setdefault("python_version", self.python_version)
        if "python_full_version" not in self.target_environment:
            env["python_full_version"] = (
                self.python_version if self.python_version.count(".") >= 2
                else f"{self.python_version}.0"
            )
        env["extra"] = extra
        return env

    def _marker_matches(self, marker, extras: Set[str]) -> bool:
        if marker is None:
            return True
        return any(marker.evaluate(self._marker_environment(extra)) for extra in ({""} | extras))

    # -- PyPI --------------------------------------------------------------

    @staticmethod
    def _select_version(
        releases: Dict[str, list],
        req: Requirement,
        python_version: Optional[str] = None,
    ) -> Optional[str]:
        """Highest available version satisfying ``req`` and requires_python."""
        valid_versions: List[Version] = []
        for ver_str, files in releases.items():
            usable = [f for f in (files or []) if not f.get("yanked")]
            if not usable:
                continue
            try:
                ver = Version(ver_str)
            except InvalidVersion:
                continue
            if ver.is_prerelease and not req.specifier.prereleases:
                continue
            if not req.specifier.contains(ver):
                continue
            if python_version:
                compatible = False
                for file_info in usable:
                    requires_python = file_info.get("requires_python")
                    if not requires_python:
                        compatible = True
                        break
                    try:
                        if SpecifierSet(requires_python).contains(
                            Version(python_version), prereleases=True
                        ):
                            compatible = True
                            break
                    except InvalidSpecifier:
                        compatible = True
                        break
                if not compatible:
                    continue
            valid_versions.append(ver)
        return str(max(valid_versions)) if valid_versions else None

    async def resolve(self, root_spec: str, ecosystem: str = "pypi") -> DependencyGraphResult:
        ecosystem = ecosystem.lower()
        if ecosystem == "npm":
            return await self.resolve_npm(root_spec)
        if ecosystem != "pypi":
            return DependencyGraphResult(
                root=root_spec, nodes={}, status=ResolutionStatus.INCOMPLETE,
                errors=[f"Unsupported ecosystem: {ecosystem}"], ecosystem=ecosystem,
            )
        return await self.resolve_pypi(root_spec)

    async def resolve_pypi(self, root_spec: str) -> DependencyGraphResult:
        try:
            root_req = Requirement(root_spec)
        except Exception as exc:
            return DependencyGraphResult(
                root=root_spec, nodes={}, status=ResolutionStatus.INCOMPLETE,
                errors=[f"Invalid PyPI requirement {root_spec!r}: {exc}"],
            )
        if root_req.url:
            # npm-style specs like name@1.2.3 parse as PEP 508 direct
            # references; never guess an ecosystem for them here.
            return DependencyGraphResult(
                root=canonicalize_name(root_req.name), nodes={},
                status=ResolutionStatus.INCOMPLETE,
                errors=[f"Direct-reference/npm-style spec not supported for PyPI: {root_spec}"],
            )

        root_name = canonicalize_name(root_req.name)
        nodes: Dict[str, DependencyNode] = {}
        errors: List[str] = []
        warnings: List[str] = []
        conflicts: List[str] = []
        chosen: Dict[str, Set[str]] = {}
        processed_extras: Dict[str, Set[str]] = {}
        visited_edges: Set[Tuple[str, str, Tuple[str, ...]]] = set()

        # Work items: (requirement, parent_key, depth, extras requested on parent)
        queue: List[Tuple[Requirement, Optional[str], int, Set[str]]] = [
            (root_req, None, 0, set(root_req.extras))
        ]

        async with self._client() as client:
            while queue:
                if len(nodes) >= self.max_packages:
                    errors.append(f"Reached max_packages limit ({self.max_packages})")
                    break
                batch, queue = queue, []
                results = await asyncio.gather(
                    *(self._resolve_pypi_one(client, item) for item in batch)
                )
                for item, outcome in zip(batch, results):
                    req, parent_key, depth, requested_extras = item
                    canon_name = canonicalize_name(req.name)
                    if outcome["error"]:
                        errors.append(outcome["error"])
                        continue
                    resolved_ver = outcome["version"]
                    ver_data = outcome["ver_data"]
                    node_key = f"{canon_name}=={resolved_ver}"

                    existing_versions = chosen.setdefault(canon_name, set())
                    if resolved_ver not in existing_versions:
                        if existing_versions:
                            conflict = (
                                f"Version conflict for {canon_name}: "
                                f"{sorted(existing_versions)} already selected, "
                                f"{req} selects {resolved_ver}"
                            )
                            conflicts.append(conflict)
                            errors.append(conflict)
                        existing_versions.add(resolved_ver)

                    if node_key not in nodes:
                        info = ver_data.get("info", {})
                        nodes[node_key] = DependencyNode(
                            name=canon_name,
                            version=resolved_ver,
                            depth=depth,
                            metadata={
                                "author": info.get("author"),
                                "author_email": info.get("author_email"),
                                "home_page": info.get("home_page"),
                                "project_urls": info.get("project_urls") or {},
                                "requires_python": info.get("requires_python"),
                                "dependency_keys": [],
                            },
                            ecosystem="pypi",
                        )
                    node = nodes[node_key]
                    node.depth = min(node.depth, depth)
                    if parent_key:
                        node.parents.add(parent_key)

                    new_extras = requested_extras - processed_extras.get(node_key, set())
                    if node_key in processed_extras and not new_extras and depth > 0:
                        continue
                    processed_extras.setdefault(node_key, set()).update(requested_extras)

                    for raw_dep in ver_data.get("info", {}).get("requires_dist") or []:
                        try:
                            child_req = Requirement(raw_dep)
                        except Exception:
                            warnings.append(f"Unparseable dependency of {node_key}: {raw_dep}")
                            continue
                        if not self._marker_matches(child_req.marker, requested_extras):
                            continue
                        child_name = canonicalize_name(child_req.name)
                        if child_name not in node.dependencies:
                            node.dependencies.append(child_name)
                        edge = (node_key, str(child_req), tuple(sorted(child_req.extras)))
                        if edge not in visited_edges:
                            visited_edges.add(edge)
                            if depth + 1 > self.max_depth:
                                errors.append(
                                    f"Max dependency depth ({self.max_depth}) exceeded at {child_name}"
                                )
                                continue
                            queue.append((child_req, node_key, depth + 1, set(child_req.extras)))

        # Fill dependency_keys now that every node is known.
        for node in nodes.values():
            keys = []
            for dep_name in node.dependencies:
                for version in sorted(chosen.get(dep_name, [])):
                    keys.append(f"{dep_name}=={version}")
            node.metadata["dependency_keys"] = keys

        status = ResolutionStatus.INCOMPLETE if errors else ResolutionStatus.COMPLETE
        return DependencyGraphResult(
            root=root_name, nodes=nodes, status=status, errors=errors,
            ecosystem="pypi", warnings=warnings, conflicts=conflicts,
        )

    async def _resolve_pypi_one(self, client: httpx.AsyncClient, item) -> Dict:
        req, _parent, _depth, _extras = item
        canon_name = canonicalize_name(req.name)
        try:
            pkg_data = await self._fetch_json(client, f"{self.pypi_base_url}/{canon_name}/json")
            resolved_ver = self._select_version(
                pkg_data.get("releases", {}), req, python_version=self.python_version
            )
            if not resolved_ver:
                # Never silently substitute the latest release for an
                # unavailable pin (e.g. a removed compromised version
                # must not resolve to a different, clean release).
                return {"error": f"No available release satisfies {req}", "version": None, "ver_data": None}
            if (pkg_data.get("info") or {}).get("version") == resolved_ver:
                ver_data = pkg_data  # latest: package document already has info
            else:
                ver_data = await self._fetch_json(
                    client, f"{self.pypi_base_url}/{canon_name}/{resolved_ver}/json"
                )
            return {"error": None, "version": resolved_ver, "ver_data": ver_data}
        except Exception as exc:
            return {"error": f"Failed to resolve {req}: {type(exc).__name__}: {exc}", "version": None, "ver_data": None}

    # -- npm ---------------------------------------------------------------

    async def resolve_npm(self, root_spec: str) -> DependencyGraphResult:
        try:
            root_name, root_range = parse_npm_spec(root_spec)
        except ValueError as exc:
            return DependencyGraphResult(
                root=root_spec, nodes={}, status=ResolutionStatus.INCOMPLETE,
                errors=[str(exc)], ecosystem="npm",
            )

        nodes: Dict[str, DependencyNode] = {}
        errors: List[str] = []
        warnings: List[str] = []
        peer_map: Dict[str, List[str]] = {}
        visited: Set[Tuple[str, str, str]] = set()

        # Work items: (name, range, parent_key, depth, optional)
        queue: List[Tuple[str, str, Optional[str], int, bool]] = [
            (root_name, root_range, None, 0, False)
        ]

        async with self._client() as client:
            while queue:
                if len(nodes) >= self.max_packages:
                    errors.append(f"Reached max_packages limit ({self.max_packages})")
                    break
                batch, queue = queue, []
                results = await asyncio.gather(
                    *(self._resolve_npm_one(client, name, rng) for name, rng, *_ in batch)
                )
                for item, outcome in zip(batch, results):
                    name, rng, parent_key, depth, optional = item
                    if outcome["error"]:
                        message = outcome["error"]
                        if optional:
                            warnings.append(f"Optional dependency skipped: {message}")
                        else:
                            errors.append(message)
                        continue
                    version = outcome["version"]
                    info = outcome["info"]
                    node_key = f"{name}@{version}"

                    if node_key not in nodes:
                        dist = info.get("dist") or {}
                        peers = [
                            f"{peer_name}@{peer_range}"
                            for peer_name, peer_range in sorted((info.get("peerDependencies") or {}).items())
                        ]
                        nodes[node_key] = DependencyNode(
                            name=name,
                            version=version,
                            depth=depth,
                            metadata={
                                "deprecated": info.get("deprecated"),
                                "engines": info.get("engines") or {},
                                "tarball": dist.get("tarball"),
                                "integrity": dist.get("integrity"),
                                "shasum": dist.get("shasum"),
                                "scripts": info.get("scripts") or {},
                                "dependency_keys": [],
                            },
                            ecosystem="npm",
                            peer_dependencies=peers,
                            optional=optional,
                        )
                        if peers:
                            peer_map[node_key] = peers
                    node = nodes[node_key]
                    node.depth = min(node.depth, depth)
                    node.optional = node.optional and optional
                    if parent_key:
                        node.parents.add(parent_key)

                    visit_key = (node_key, parent_key or "", rng)
                    already_expanded = any(v[0] == node_key for v in visited)
                    visited.add(visit_key)
                    if already_expanded:
                        continue

                    deps: Dict[str, Tuple[str, bool]] = {}
                    for dep_name, dep_range in (info.get("dependencies") or {}).items():
                        deps[dep_name] = (str(dep_range), False)
                    for dep_name, dep_range in (info.get("optionalDependencies") or {}).items():
                        deps.setdefault(dep_name, (str(dep_range), True))

                    for dep_name, (dep_range, dep_optional) in sorted(deps.items()):
                        if dep_name not in node.dependencies:
                            node.dependencies.append(dep_name)
                        if depth + 1 > self.max_depth:
                            errors.append(
                                f"Max dependency depth ({self.max_depth}) exceeded at {dep_name}"
                            )
                            continue
                        queue.append((dep_name, dep_range, node_key, depth + 1, dep_optional))

        for node in nodes.values():
            node.metadata["dependency_keys"] = [
                key for key in nodes
                if nodes[key].name in node.dependencies
            ]

        status = ResolutionStatus.INCOMPLETE if errors else ResolutionStatus.COMPLETE
        return DependencyGraphResult(
            root=root_name, nodes=nodes, status=status, errors=errors,
            ecosystem="npm", warnings=warnings, peer_dependencies=peer_map,
        )

    async def _resolve_npm_one(self, client: httpx.AsyncClient, name: str, rng: str) -> Dict:
        try:
            if parse_range(rng) is None and rng not in ("latest",):
                # Could still be a dist-tag; checked against metadata below.
                pass
            url = f"{self.npm_base_url}/{quote(name, safe='')}"
            # Abbreviated metadata: versions + deps + dist, far smaller
            # than the full registry document for popular packages.
            data = await self._fetch_json(
                client, url, accept="application/vnd.npm.install-v1+json"
            )
            versions = data.get("versions") or {}
            dist_tags = data.get("dist-tags") or {}
            if rng in dist_tags:
                version = dist_tags[rng]
            elif parse_range(rng) is None:
                return {"error": f"Unsupported npm range for {name}: {rng!r}", "version": None, "info": None}
            else:
                version = max_satisfying(
                    [v for v in versions if parse_version(v) is not None], rng
                )
            if not version or version not in versions:
                return {
                    "error": f"No available npm release satisfies {name}@{rng}",
                    "version": None, "info": None,
                }
            return {"error": None, "version": version, "info": versions[version]}
        except Exception as exc:
            return {"error": f"Failed to resolve npm {name}@{rng}: {type(exc).__name__}: {exc}", "version": None, "info": None}


# ---------------------------------------------------------------------------
# Lockfile / requirements parsing (inventory + provenance, no network).
# A lockfile is untrusted input: `resolved` URLs are validated against the
# registry allowlist and non-registry hosts are flagged, never fetched here.
# ---------------------------------------------------------------------------

def _lockfile_node(name: str, version, resolved, integrity, depth: int) -> Dict:
    node: Dict[str, object] = {
        "name": name, "version": version, "resolved": resolved,
        "integrity": integrity, "depth": depth,
        "registry_host_ok": None, "warnings": [],
    }
    if resolved:
        try:
            validate_registry_url(str(resolved), artifact=True)
            node["registry_host_ok"] = True
        except Exception as exc:
            node["registry_host_ok"] = False
            warnings_list = node.setdefault("warnings", [])
            assert isinstance(warnings_list, list)
            warnings_list.append(
                f"resolved URL is not an allowlisted registry artifact URL: {exc}")
    return node


def parse_lockfile(content) -> Dict:
    """Parse npm package-lock.json / npm-shrinkwrap.json (lockfile v1/v2/v3).

    Returns {"lockfile_version", "nodes": [{name, version, resolved,
    integrity, depth, registry_host_ok, warnings}], "warnings": [...]}.
    Hostile `resolved` URLs (non-registry/private hosts) are flagged in
    node warnings and registry_host_ok=False; nothing is fetched.
    """
    import json as _json

    data = _json.loads(content) if isinstance(content, (str, bytes)) else dict(content)
    version = data.get("lockfileVersion", 1)
    nodes: List[Dict] = []
    warnings: List[str] = []

    packages = data.get("packages")
    if isinstance(packages, dict) and packages:
        # v2/v3: keys are install paths; "" is the root project.
        for path, info in sorted(packages.items()):
            if not path or not isinstance(info, dict):
                continue
            name = info.get("name")
            if not name:
                # Derive from path: last node_modules/<name> segment
                # (scoped names keep @scope/name).
                marker = "node_modules/"
                idx = path.rfind(marker)
                name = path[idx + len(marker):] if idx != -1 else path
            depth = path.count("node_modules/")
            nodes.append(_lockfile_node(
                name, info.get("version"), info.get("resolved"),
                info.get("integrity"), depth))
    else:
        # v1: nested "dependencies" tree.
        def walk(deps: Dict, depth: int) -> None:
            for name, info in sorted((deps or {}).items()):
                if not isinstance(info, dict):
                    continue
                nodes.append(_lockfile_node(
                    name, info.get("version"), info.get("resolved"),
                    info.get("integrity"), depth))
                walk(info.get("dependencies") or {}, depth + 1)
        walk(data.get("dependencies") or {}, 1)
        if version not in (1, 2, 3):
            warnings.append(f"unrecognised lockfileVersion {version!r}; parsed as v1")
    flagged = [n for n in nodes if n["registry_host_ok"] is False]
    if flagged:
        warnings.append(
            f"{len(flagged)} lockfile entr{'y' if len(flagged) == 1 else 'ies'} "
            "resolve outside allowlisted registries")
    return {"lockfile_version": version, "nodes": nodes, "warnings": warnings}


def parse_requirements(content: str) -> Dict:
    """Parse a PyPI requirements.txt (inventory only, no network).

    Only exact `name==version` pins are fully resolved; ranges/extras are
    recorded as unresolved constraints. Index-url options and direct-URL
    requirements are flagged: untrusted requirements files must not be able
    to redirect downloads away from the official registry.
    """
    nodes: List[Dict] = []
    warnings: List[str] = []
    for raw in (content or "").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("-"):
            warnings.append(f"requirements option line flagged, not honoured: {line}")
            continue
        line = line.split(" #", 1)[0].strip().rstrip("\\").strip()
        if not line:
            continue
        if "://" in line or line.lower().startswith(("git+", "hg+", "svn+", "bzr+")):
            warnings.append(f"direct-URL requirement flagged, not resolved: {line}")
            nodes.append({"name": line.split("@")[0].strip() or line,
                          "version": None, "specifier": line,
                          "resolved": False, "warnings": ["direct URL requirement"]})
            continue
        try:
            req = Requirement(line)
        except Exception as exc:
            warnings.append(f"unparseable requirement line {line!r}: {exc}")
            continue
        pins = [s.version for s in req.specifier if s.operator == "=="
                and "*" not in s.version]
        nodes.append({
            "name": canonicalize_name(req.name),
            "version": pins[0] if len(pins) == 1 and len(list(req.specifier)) == 1 else None,
            "specifier": str(req.specifier),
            "extras": sorted(req.extras),
            "resolved": bool(len(pins) == 1 and len(list(req.specifier)) == 1),
            "warnings": [] if pins else ["not an exact pin; version unresolved"],
        })
    return {"nodes": nodes, "warnings": warnings}
