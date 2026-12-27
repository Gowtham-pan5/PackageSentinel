from __future__ import annotations

from urllib.parse import quote

from packaging.version import InvalidVersion, Version

from .base import RegistryError, ReleaseArtifact, ReleasePair
from .common import filename_from_url, get_json


class PyPIRegistry:
    base_url = "https://pypi.org/pypi"

    def metadata(self, package: str) -> dict:
        return get_json(f"{self.base_url}/{quote(package, safe='')}/json")

    def release(self, package: str, version: str) -> dict:
        return get_json(f"{self.base_url}/{quote(package, safe='')}/{quote(version, safe='')}/json")

    def _artifact(self, package: str, version: str, file_info: dict) -> ReleaseArtifact:
        url = file_info.get("url")
        if not url:
            raise RegistryError(f"PyPI release {package} {version} has no downloadable URL")
        digests = file_info.get("digests") or {}
        dependencies: dict[str, str] = {}
        return ReleaseArtifact(
            ecosystem="pypi",
            package=package,
            version=version,
            url=url,
            filename=file_info.get("filename") or filename_from_url(url, f"{package}-{version}"),
            sha256=digests.get("sha256"),
            dependencies=dependencies,
            metadata={
                "packagetype": file_info.get("packagetype"),
                "upload_time_iso_8601": file_info.get("upload_time_iso_8601"),
                "yanked": file_info.get("yanked", False),
                "requires_python": file_info.get("requires_python"),
            },
        )

    def _choose_file(self, files: list[dict]) -> dict:
        usable = [item for item in files if item.get("url") and not item.get("yanked", False)]
        if not usable:
            usable = [item for item in files if item.get("url")]
        if not usable:
            raise RegistryError("No usable PyPI distribution file was found")
        # Prefer wheels to avoid executing build backends just to install. Sdist is fallback.
        def rank(item: dict):
            filename = str(item.get("filename", "")).lower()
            if item.get("packagetype") == "bdist_wheel" and ("-none-any.whl" in filename):
                return (0, filename)
            if item.get("packagetype") == "sdist":
                return (1, filename)
            if item.get("packagetype") == "bdist_wheel":
                return (2, filename)
            return (3, filename)
        usable.sort(key=rank)
        return usable[0]

    def resolve_pair(self, package: str, version: str | None = None) -> ReleasePair:
        metadata = self.metadata(package)
        info = metadata.get("info") or {}
        versions = list((metadata.get("releases") or {}).keys())
        candidate_version = version or info.get("version")
        if not candidate_version:
            raise RegistryError(f"Could not determine latest PyPI version for {package}")
        if candidate_version not in versions:
            # Version-specific JSON still confirms that the requested release exists.
            candidate_json = self.release(package, candidate_version)
            candidate_info = candidate_json.get("info") or {}
            candidate_files = candidate_json.get("urls") or []
            if not candidate_files:
                raise RegistryError(f"No files available for {package} {candidate_version}")
            candidate_deps = {str(x).split(";")[0].strip().split(" ")[0]: str(x) for x in (candidate_info.get("requires_dist") or [])}
            candidate_file = self._choose_file(candidate_files)
            candidate = self._artifact(package, candidate_version, candidate_file)
            candidate.dependencies = candidate_deps
            return ReleasePair(previous=None, candidate=candidate)

        try:
            valid_versions = []
            for value in versions:
                if value == candidate_version:
                    continue
                try:
                    parsed = Version(value)
                    valid_versions.append(parsed)
                except InvalidVersion:
                    continue
            current = Version(candidate_version)
            earlier = [value for value in sorted(set(valid_versions)) if value < current]
            previous_version = str(earlier[-1]) if earlier else None
        except InvalidVersion:
            previous_version = None

        cand_json = self.release(package, candidate_version)
        cand_info = cand_json.get("info") or {}
        cand_files = cand_json.get("urls") or []
        if not cand_files:
            raise RegistryError(f"No files available for {package} {candidate_version}")
        candidate = self._artifact(package, candidate_version, self._choose_file(cand_files))
        candidate.dependencies = {str(x).split(";")[0].strip().split(" ")[0]: str(x) for x in (cand_info.get("requires_dist") or [])}

        previous = None
        if previous_version:
            prev_json = self.release(package, previous_version)
            prev_info = prev_json.get("info") or {}
            prev_files = prev_json.get("urls") or []
            if prev_files:
                previous = self._artifact(package, previous_version, self._choose_file(prev_files))
                previous.dependencies = {str(x).split(";")[0].strip().split(" ")[0]: str(x) for x in (prev_info.get("requires_dist") or [])}
        return ReleasePair(previous=previous, candidate=candidate)
