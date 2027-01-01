"""Offline wheelhouse builder.

Downloads the exact resolved artifacts (wheels for PyPI, tarballs for npm)
into a local directory so the sandbox can install with no network access.
Downloading is not executing: pip is used with ``--only-binary=:all:``
(so no sdist build code runs here) and npm with ``--ignore-scripts``.

Every artifact is reported individually; anything that cannot be fetched
or whose hash does not match the registry metadata lands in ``missing``
and makes the result INCOMPLETE rather than silently shrinking the graph.
"""
from __future__ import annotations

import base64
import hashlib
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, Iterable, List, Optional, Sequence, Tuple

BUILD_BACKENDS = ("setuptools", "wheel", "hatchling", "flit-core", "poetry-core")

# Official registries are pinned explicitly so a hostile pip.conf/npmrc or
# environment cannot silently redirect downloads to another index.
PYPI_INDEX_URL = "https://pypi.org/simple"
NPM_REGISTRY_URL = "https://registry.npmjs.org"

# Package names/versions come from registry metadata (untrusted). They are
# passed as subprocess argv (no shell), but a name like "--index-url=..."
# or "-rrequirements" would be parsed by pip/npm as an option. Validate
# strictly before any subprocess: no leading '-', no URLs, no path
# separators, no shell/option metacharacters.
_PYPI_NAME_RE = re.compile(r"^(?:[A-Za-z0-9]|[A-Za-z0-9][A-Za-z0-9._-]*[A-Za-z0-9])$")
_NPM_NAME_RE = re.compile(
    r"^(?:@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*$"
)
_VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.!+_-]*$")


def validate_package_spec(name: str, version: str, ecosystem: str) -> str | None:
    """Return an error string if name/version is unsafe, else None."""
    if not name or name.startswith("-") or any(c in name for c in "/\\:@ 	;|&$`'\"<>"):
        # npm scoped names contain one '/' and leading '@'; handled below.
        if not (ecosystem == "npm" and _NPM_NAME_RE.match(name or "")):
            return f"Refusing unsafe package name: {name!r}"
    if ecosystem == "npm":
        if not _NPM_NAME_RE.match(name):
            return f"Refusing unsafe npm package name: {name!r}"
    elif not _PYPI_NAME_RE.match(name) or ".." in name:
        return f"Refusing unsafe PyPI package name: {name!r}"
    if version and (version.startswith("-") or not _VERSION_RE.match(version)):
        return f"Refusing unsafe package version: {version!r}"
    return None

Runner = Callable[..., subprocess.CompletedProcess]


@dataclass
class WheelhouseEntry:
    name: str
    version: str
    ecosystem: str
    filename: str = ""
    path: str = ""
    sha256: str = ""
    status: str = "missing"  # downloaded | cached | missing | hash_mismatch
    error: str = ""


@dataclass
class WheelhouseResult:
    wheelhouse_dir: str
    entries: List[WheelhouseEntry] = field(default_factory=list)
    errors: List[str] = field(default_factory=list)

    @property
    def missing(self) -> List[WheelhouseEntry]:
        return [e for e in self.entries if e.status in ("missing", "hash_mismatch")]

    @property
    def status(self) -> str:
        return "incomplete" if (self.missing or self.errors) else "complete"

    @property
    def complete(self) -> bool:
        return self.status == "complete"


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def verify_integrity(path: Path, integrity: str) -> bool:
    """Verify an npm SRI integrity string (e.g. ``sha512-<base64>``)."""
    for token in (integrity or "").split():
        if "-" not in token:
            continue
        algorithm, encoded = token.split("-", 1)
        if algorithm not in ("sha512", "sha384", "sha256", "sha1"):
            continue
        digest = hashlib.new(algorithm, path.read_bytes()).digest()
        try:
            expected = base64.b64decode(encoded.split("?", 1)[0])
        except Exception:
            continue
        if digest == expected:
            return True
    return False


def _wheel_prefix(name: str, version: str) -> str:
    # Wheel filenames escape runs of -_. to _ in the distribution name.
    escaped = re.sub(r"[-_.]+", "_", name)
    return f"{escaped}-{version}-"


def _find_wheel(directory: Path, name: str, version: str) -> Optional[Path]:
    prefix = _wheel_prefix(name, version).lower()
    candidates = [
        p for p in directory.glob("*.whl") if p.name.lower().startswith(prefix)
    ]
    return sorted(candidates)[0] if candidates else None


def _node_field(node, field_name: str, default=None):
    if isinstance(node, dict):
        return node.get(field_name, default)
    return getattr(node, field_name, default)


def build_pypi_wheelhouse(
    nodes: Iterable,
    wheelhouse_dir: Path,
    *,
    python_executable: Optional[str] = None,
    include_build_backends: bool = False,
    runner: Runner = subprocess.run,
    timeout_sec: int = 300,
) -> WheelhouseResult:
    wheelhouse_dir = Path(wheelhouse_dir)
    wheelhouse_dir.mkdir(parents=True, exist_ok=True)
    result = WheelhouseResult(wheelhouse_dir=str(wheelhouse_dir))
    python = python_executable or sys.executable

    specs: List[Tuple[str, str, Dict]] = []
    for node in nodes:
        specs.append((
            str(_node_field(node, "name")),
            str(_node_field(node, "version")),
            dict(_node_field(node, "metadata", {}) or {}),
        ))
    if include_build_backends:
        for backend in BUILD_BACKENDS:
            specs.append((backend, "", {}))

    for name, version, metadata in specs:
        entry = WheelhouseEntry(name=name, version=version, ecosystem="pypi")
        result.entries.append(entry)
        spec_error = validate_package_spec(name, version, "pypi")
        if spec_error:
            entry.error = spec_error
            result.errors.append(spec_error)
            continue
        existing = _find_wheel(wheelhouse_dir, name, version) if version else None
        if existing is None:
            spec = f"{name}=={version}" if version else name
            cmd = [
                python, "-m", "pip", "download",
                "--only-binary=:all:", "--no-deps", "--no-input",
                "--disable-pip-version-check",
                "--index-url", PYPI_INDEX_URL,
                "-d", str(wheelhouse_dir), spec,
            ]
            try:
                proc = runner(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
            except Exception as exc:  # timeout / launch failure
                entry.error = f"pip download failed for {spec}: {type(exc).__name__}: {exc}"
                result.errors.append(entry.error)
                continue
            if proc.returncode != 0:
                tail = (proc.stderr or proc.stdout or "").strip().splitlines()
                entry.error = f"pip download failed for {spec}: {tail[-1] if tail else proc.returncode}"
                result.errors.append(entry.error)
                continue
            existing = _find_wheel(wheelhouse_dir, name, version) if version else None
            if existing is None:
                # Build backend without a pinned version: newest matching wheel.
                prefix = re.sub(r"[-_.]+", "_", name).lower() + "-"
                matches = sorted(
                    p for p in wheelhouse_dir.glob("*.whl")
                    if p.name.lower().startswith(prefix)
                )
                existing = matches[-1] if matches else None
            entry.status = "downloaded"
        else:
            entry.status = "cached"

        if existing is None:
            entry.status = "missing"
            entry.error = f"No wheel found in wheelhouse for {name}=={version}"
            result.errors.append(entry.error)
            continue
        entry.filename = existing.name
        entry.path = str(existing)
        entry.sha256 = file_sha256(existing)
        expected = metadata.get("sha256")
        if expected and str(expected).lower() != entry.sha256.lower():
            entry.status = "hash_mismatch"
            entry.error = f"SHA-256 mismatch for {name}=={version}"
            result.errors.append(entry.error)
    return result


def _npm_tarball_name(name: str, version: str) -> str:
    # npm pack names scoped packages scope-name-version.tgz (no @, / -> -).
    flat = name.lstrip("@").replace("/", "-")
    return f"{flat}-{version}.tgz"


def build_npm_wheelhouse(
    nodes: Iterable,
    wheelhouse_dir: Path,
    *,
    npm_executable: Optional[str] = None,
    runner: Runner = subprocess.run,
    timeout_sec: int = 300,
) -> WheelhouseResult:
    wheelhouse_dir = Path(wheelhouse_dir)
    npm_dir = wheelhouse_dir / "npm"
    npm_dir.mkdir(parents=True, exist_ok=True)
    result = WheelhouseResult(wheelhouse_dir=str(wheelhouse_dir))
    npm = npm_executable or shutil.which("npm") or "npm"

    for node in nodes:
        name = str(_node_field(node, "name"))
        version = str(_node_field(node, "version"))
        metadata = dict(_node_field(node, "metadata", {}) or {})
        entry = WheelhouseEntry(name=name, version=version, ecosystem="npm")
        result.entries.append(entry)
        spec_error = validate_package_spec(name, version, "npm")
        if spec_error:
            entry.error = spec_error
            result.errors.append(spec_error)
            continue
        target = npm_dir / _npm_tarball_name(name, version)
        if target.exists():
            entry.status = "cached"
        else:
            cmd = [
                npm, "pack", f"{name}@{version}",
                "--pack-destination", str(npm_dir),
                "--ignore-scripts", "--no-audit", "--no-fund",
                "--registry", NPM_REGISTRY_URL,
            ]
            try:
                proc = runner(cmd, capture_output=True, text=True, timeout=timeout_sec, check=False)
            except Exception as exc:
                entry.error = f"npm pack failed for {name}@{version}: {type(exc).__name__}: {exc}"
                result.errors.append(entry.error)
                continue
            if proc.returncode != 0 or not target.exists():
                tail = (proc.stderr or proc.stdout or "").strip().splitlines()
                entry.error = f"npm pack failed for {name}@{version}: {tail[-1] if tail else proc.returncode}"
                result.errors.append(entry.error)
                continue
            entry.status = "downloaded"
        entry.filename = target.name
        entry.path = str(target)
        entry.sha256 = file_sha256(target)
        integrity = metadata.get("integrity")
        if integrity and not verify_integrity(target, str(integrity)):
            entry.status = "hash_mismatch"
            entry.error = f"Integrity mismatch for {name}@{version}"
            result.errors.append(entry.error)
    return result


def build_wheelhouse(
    graph_or_nodes,
    wheelhouse_dir: Path,
    *,
    ecosystem: Optional[str] = None,
    include_build_backends: bool = False,
    python_executable: Optional[str] = None,
    npm_executable: Optional[str] = None,
    runner: Runner = subprocess.run,
) -> WheelhouseResult:
    """Build a wheelhouse from a DependencyGraphResult or a node iterable."""
    nodes: Sequence = getattr(graph_or_nodes, "all_packages", None) or list(graph_or_nodes)
    eco = ecosystem or getattr(graph_or_nodes, "ecosystem", None) or (
        str(_node_field(nodes[0], "ecosystem", "pypi")) if nodes else "pypi"
    )
    if eco == "npm":
        return build_npm_wheelhouse(
            nodes, Path(wheelhouse_dir), npm_executable=npm_executable, runner=runner
        )
    return build_pypi_wheelhouse(
        nodes, Path(wheelhouse_dir),
        python_executable=python_executable,
        include_build_backends=include_build_backends,
        runner=runner,
    )
