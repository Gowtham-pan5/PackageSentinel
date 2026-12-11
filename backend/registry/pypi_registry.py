"""PyPI registry client."""
import requests
from backend.config import PYPI_REGISTRY_URL


def get_metadata(package: str) -> dict:
    r = requests.get(f"{PYPI_REGISTRY_URL}/{package}/json", timeout=30)
    r.raise_for_status()
    return r.json()


def list_versions(package: str) -> list[str]:
    releases = get_metadata(package).get("releases", {})
    dated = {
        v: min(f["upload_time"] for f in files)
        for v, files in releases.items() if files
    }
    return sorted(dated, key=dated.get)  # upload-time order


def download_release(package: str, version: str, dest: str) -> str:
    # TODO: download sdist/wheel URL for this version and save to dest
    raise NotImplementedError
