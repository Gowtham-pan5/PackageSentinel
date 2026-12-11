"""Fetch release metadata and artifacts for an ecosystem."""
from backend.registry import npm_registry, pypi_registry

_CLIENTS = {"npm": npm_registry, "pypi": pypi_registry}


def get_client(ecosystem: str):
    try:
        return _CLIENTS[ecosystem]
    except KeyError:
        raise ValueError(f"Unsupported ecosystem: {ecosystem}")


def list_versions(ecosystem: str, package: str) -> list[str]:
    return get_client(ecosystem).list_versions(package)


def download_release(ecosystem: str, package: str, version: str, dest: str) -> str:
    return get_client(ecosystem).download_release(package, version, dest)
