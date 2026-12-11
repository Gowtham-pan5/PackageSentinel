"""npm registry client."""
import requests
from backend.config import NPM_REGISTRY_URL


def get_metadata(package: str) -> dict:
    r = requests.get(f"{NPM_REGISTRY_URL}/{package}", timeout=30)
    r.raise_for_status()
    return r.json()


def list_versions(package: str) -> list[str]:
    meta = get_metadata(package)
    times = meta.get("time", {})
    versions = [v for v in meta.get("versions", {}) if v in times]
    return sorted(versions, key=lambda v: times[v])  # publish-time order


def download_release(package: str, version: str, dest: str) -> str:
    # TODO: download dist.tarball from metadata and save to dest
    raise NotImplementedError
