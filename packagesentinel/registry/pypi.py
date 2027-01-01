from __future__ import annotations

import re
from urllib.parse import quote

from packaging.requirements import InvalidRequirement, Requirement
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import InvalidVersion, Version

from .base import RegistryError, ReleaseArtifact, ReleasePair
from .common import filename_from_url, get_json

_EXTRA_RE = re.compile(r"""extra\s*==\s*['"]([^'"]+)['"]""")


def parse_requires_dist(requires_dist: list | None) -> tuple[dict[str, str], dict[str, str], list[dict]]:
    """Parse PEP 508 requires_dist into (plain_deps, extras_deps, details).

    Plain dependencies are those installed by a default install. Entries
    gated behind an extra (``; extra == "opentelemetry"``) are kept in
    extras_deps/details but must not count as plain dependencies, otherwise
    dependency_tree_complete can never be true for packages with extras.
    Names are canonicalized so charset-normalizer == charset_normalizer.
    """
    plain: dict[str, str] = {}
    extras_deps: dict[str, str] = {}
    details: list[dict] = []
    for raw in requires_dist or []:
        text = str(raw).strip()
        if not text:
            continue
        try:
            req = Requirement(text)
        except InvalidRequirement:
            details.append({"raw": text, "parse_error": True})
            continue
        name = canonicalize_name(req.name)
        specifier = str(req.specifier) or "*"
        marker = str(req.marker) if req.marker else None
        marker_extras = _EXTRA_RE.findall(marker or "")
        # Extra-gated if the marker does not hold for a plain install but
        # holds when one of its named extras is requested.
        extra_gated = False
        if req.marker is not None and marker_extras:
            try:
                plain_ok = req.marker.evaluate({"extra": ""})
            except Exception:
                plain_ok = False
            extra_gated = not plain_ok
        detail = {
            "name": name,
            "specifier": specifier,
            "extras": sorted(req.extras),
            "marker": marker,
            "url": req.url,
            "extra_gated": extra_gated,
            "raw": text,
        }
        details.append(detail)
        value = specifier
        if req.extras:
            value = f"[{','.join(sorted(req.extras))}]{value}"
        if marker and not extra_gated:
            value = f"{value} ; {marker}"
        target = extras_deps if extra_gated else plain
        if name in target and target[name] != value:
            target[name] = "; ".join(sorted({target[name], value}))
        else:
            target.setdefault(name, value)
    return plain, extras_deps, details


def previous_stable_version(versions, candidate_version: str) -> str | None:
    """Previous stable release before candidate (skip dev/prereleases).

    ``versions`` may be an iterable of version strings or a releases dict
    (version -> files); dict entries with no files (removed releases) are
    skipped. If the candidate itself is a prerelease, earlier prereleases
    are eligible predecessors.
    """
    if isinstance(versions, dict):
        candidates = [v for v, files in versions.items() if files]
    else:
        candidates = list(versions)
    try:
        current = Version(candidate_version)
    except InvalidVersion:
        return None
    earlier: list[Version] = []
    for value in candidates:
        if value == candidate_version:
            continue
        try:
            parsed = Version(value)
        except InvalidVersion:
            continue
        if parsed >= current:
            continue
        if parsed.is_prerelease and not current.is_prerelease:
            continue
        earlier.append(parsed)
    return str(max(earlier)) if earlier else None


def _wheel_rank(filename: str) -> tuple:
    """Rank distribution files: none-any wheel, compatible platform wheel,
    other wheel, then sdist last (sdists contain code users never install,
    e.g. grpcio third_party/test trees)."""
    lower = filename.lower()
    if lower.endswith(".whl"):
        if "-none-any.whl" in lower:
            return (0, 0, lower)
        try:
            _dist, _ver, _build, tags = parse_wheel_filename(filename)
        except Exception:
            return (2, 0, lower)
        supported = list(sys_tags())
        ranks = [supported.index(tag) for tag in tags if tag in supported]
        if ranks:
            return (1, min(ranks), lower)
        return (2, 0, lower)
    if lower.endswith((".tar.gz", ".tgz", ".zip")):
        return (3, 0, lower)
    return (4, 0, lower)


class PyPIRegistry:
    base_url = "https://pypi.org/pypi"

    def metadata(self, package: str) -> dict:
        return get_json(f"{self.base_url}/{quote(package, safe='')}/json")

    def release(self, package: str, version: str) -> dict:
        return get_json(f"{self.base_url}/{quote(package, safe='')}/{quote(version, safe='')}/json")

    def _artifact(self, package: str, version: str, file_info: dict,
                  info: dict | None = None) -> ReleaseArtifact:
        url = file_info.get("url")
        if not url:
            raise RegistryError(f"PyPI release {package} {version} has no downloadable URL")
        digests = file_info.get("digests") or {}
        plain_deps, extras_deps, details = parse_requires_dist((info or {}).get("requires_dist"))
        return ReleaseArtifact(
            ecosystem="pypi",
            package=package,
            version=version,
            url=url,
            filename=file_info.get("filename") or filename_from_url(url, f"{package}-{version}"),
            sha256=digests.get("sha256"),
            dependencies=plain_deps,
            metadata={
                "packagetype": file_info.get("packagetype"),
                "upload_time_iso_8601": file_info.get("upload_time_iso_8601"),
                "yanked": file_info.get("yanked", False),
                "requires_python": file_info.get("requires_python"),
                "extras_dependencies": extras_deps,
                "dependency_details": details,
                "plain_dependency_names": sorted(plain_deps),
            },
        )

    def _choose_file(self, files: list[dict]) -> dict:
        usable = [item for item in files if item.get("url") and not item.get("yanked", False)]
        if not usable:
            usable = [item for item in files if item.get("url")]
        if not usable:
            raise RegistryError("No usable PyPI distribution file was found")
        usable.sort(key=lambda item: _wheel_rank(str(item.get("filename", ""))))
        return usable[0]

    def resolve_pair(self, package: str, version: str | None = None) -> ReleasePair:
        metadata = self.metadata(package)
        info = metadata.get("info") or {}
        releases = metadata.get("releases") or {}
        candidate_version = version or info.get("version")
        if not candidate_version:
            raise RegistryError(f"Could not determine latest PyPI version for {package}")
        if candidate_version not in releases:
            # Version-specific JSON still confirms that the requested release exists.
            candidate_json = self.release(package, candidate_version)
            candidate_info = candidate_json.get("info") or {}
            candidate_files = candidate_json.get("urls") or []
            if not candidate_files:
                raise RegistryError(f"No files available for {package} {candidate_version}")
            candidate = self._artifact(
                package, candidate_version, self._choose_file(candidate_files), candidate_info
            )
            return ReleasePair(previous=None, candidate=candidate)

        previous_version = previous_stable_version(releases, candidate_version)

        cand_json = self.release(package, candidate_version)
        cand_info = cand_json.get("info") or {}
        cand_files = cand_json.get("urls") or []
        if not cand_files:
            raise RegistryError(f"No files available for {package} {candidate_version}")
        candidate = self._artifact(
            package, candidate_version, self._choose_file(cand_files), cand_info
        )

        previous = None
        if previous_version:
            prev_json = self.release(package, previous_version)
            prev_info = prev_json.get("info") or {}
            prev_files = prev_json.get("urls") or []
            if prev_files:
                previous = self._artifact(
                    package, previous_version, self._choose_file(prev_files), prev_info
                )
        return ReleasePair(previous=previous, candidate=candidate)
