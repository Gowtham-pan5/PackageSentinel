"""Pair a candidate release N with its predecessor N-1."""
from backend.registry.registry_collector import list_versions


def pair_versions(ecosystem: str, package: str, version: str):
    """Return (candidate, previous) as dicts. previous is None for first release."""
    versions = list_versions(ecosystem, package)
    if version not in versions:
        raise ValueError(f"{package}=={version} not found on {ecosystem}")
    i = versions.index(version)
    previous = versions[i - 1] if i > 0 else None
    return (
        {"ecosystem": ecosystem, "package": package, "version": version},
        {"ecosystem": ecosystem, "package": package, "version": previous} if previous else None,
    )
