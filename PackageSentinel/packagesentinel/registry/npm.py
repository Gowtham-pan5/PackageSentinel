from __future__ import annotations

import re
from urllib.parse import quote

from .base import RegistryError, ReleaseArtifact, ReleasePair
from .common import filename_from_url, get_json

_SEMVER = re.compile(
    r"^(0|[1-9]\d*)\.(0|[1-9]\d*)\.(0|[1-9]\d*)"
    r"(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$"
)


def semver_key(value: str):
    """Return a SemVer precedence key, including numeric prerelease ordering.

    Build metadata is ignored for precedence. Invalid registry version strings
    sort before valid SemVer values and are never treated as valid predecessors.
    """
    normalized = value[1:] if value.startswith("v") else value
    match = _SEMVER.fullmatch(normalized)
    if not match:
        return (-1, value.lower())
    major, minor, patch, prerelease = match.groups()
    if prerelease is None:
        return (int(major), int(minor), int(patch), 1, ())

    identifiers = prerelease.split(".")
    # SemVer forbids leading zeroes in numeric prerelease identifiers.
    if any(part.isdigit() and len(part) > 1 and part.startswith("0") for part in identifiers):
        return (-1, value.lower())
    pre_key = tuple((0, int(part)) if part.isdigit() else (1, part) for part in identifiers)
    return (int(major), int(minor), int(patch), 0, pre_key)


class NpmRegistry:
    base_url = "https://registry.npmjs.org"

    def metadata(self, package: str) -> dict:
        return get_json(f"{self.base_url}/{quote(package, safe='@/')}")

    def _artifact(self, package: str, version: str, info: dict) -> ReleaseArtifact:
        dist = info.get("dist") or {}
        tarball = dist.get("tarball")
        if not tarball:
            raise RegistryError(f"npm release {package}@{version} has no tarball URL")
        return ReleaseArtifact(
            ecosystem="npm",
            package=package,
            version=version,
            url=tarball,
            filename=filename_from_url(tarball, f"{package.replace('/', '-')}-{version}.tgz"),
            expected_integrity=dist.get("integrity"),
            metadata={
                "shasum": dist.get("shasum"),
                "scripts": info.get("scripts") or {},
                "engines": info.get("engines") or {},
                "deprecated": info.get("deprecated"),
            },
            dependencies={**(info.get("dependencies") or {}), **(info.get("optionalDependencies") or {})},
        )

    def resolve_pair(self, package: str, version: str | None = None) -> ReleasePair:
        metadata = self.metadata(package)
        versions = metadata.get("versions") or {}
        tags = metadata.get("dist-tags") or {}
        candidate_version = version or tags.get("latest")
        if not candidate_version or candidate_version not in versions:
            raise RegistryError(f"Requested npm version {candidate_version!r} was not found for {package}")
        ordered = sorted(versions.keys(), key=semver_key)
        try:
            idx = ordered.index(candidate_version)
        except ValueError:
            idx = -1
        previous_version = ordered[idx - 1] if idx > 0 else None
        candidate = self._artifact(package, candidate_version, versions[candidate_version])
        previous = self._artifact(package, previous_version, versions[previous_version]) if previous_version else None
        return ReleasePair(previous=previous, candidate=candidate)
