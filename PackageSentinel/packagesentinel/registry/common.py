from __future__ import annotations

import base64
import hashlib
import re
from pathlib import Path
from urllib.parse import unquote, urlparse

import requests
from packaging.version import InvalidVersion, Version

from .base import RegistryError, ReleaseArtifact


SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "PackageSentinel-Research/0.1 (+defensive-package-analysis)"})


def get_json(url: str, timeout: int = 25) -> dict:
    try:
        response = SESSION.get(url, timeout=timeout, headers={"Accept": "application/json"})
        response.raise_for_status()
        return response.json()
    except (requests.RequestException, ValueError) as exc:
        raise RegistryError(f"Registry request failed for {url}: {exc}") from exc


def filename_from_url(url: str, fallback: str) -> str:
    name = Path(unquote(urlparse(url).path)).name
    return name or fallback


def version_sort_key(value: str):
    try:
        return (1, Version(value))
    except InvalidVersion:
        # Keep invalid/non-PEP-440 versions deterministic and after valid versions.
        return (0, value.lower())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def download_artifact(artifact: ReleaseArtifact, destination: Path, max_bytes: int, timeout: int = 60) -> ReleaseArtifact:
    destination.mkdir(parents=True, exist_ok=True)
    path = destination / artifact.filename
    digest = hashlib.sha256()
    total = 0
    try:
        with SESSION.get(artifact.url, stream=True, timeout=timeout) as response:
            response.raise_for_status()
            with path.open("wb") as output:
                for chunk in response.iter_content(chunk_size=1024 * 256):
                    if not chunk:
                        continue
                    total += len(chunk)
                    if total > max_bytes:
                        raise RegistryError(f"Artifact exceeds configured size limit ({max_bytes} bytes)")
                    digest.update(chunk)
                    output.write(chunk)
    except Exception:
        path.unlink(missing_ok=True)
        raise
    actual = digest.hexdigest()
    registry_hash_present = bool(artifact.sha256 or artifact.expected_integrity or (artifact.metadata or {}).get("shasum"))
    if artifact.sha256 and artifact.sha256.lower() != actual.lower():
        path.unlink(missing_ok=True)
        raise RegistryError(f"SHA-256 mismatch for {artifact.package} {artifact.version}")
    # npm commonly publishes Subresource Integrity tokens (sha512-...) and a legacy SHA-1 shasum.
    integrity = artifact.expected_integrity
    integrity_verified = False
    if integrity:
        verified = False
        for token in integrity.split():
            if "-" not in token:
                continue
            algorithm, encoded = token.split("-", 1)
            if algorithm not in ("sha512", "sha384", "sha256", "sha1"):
                continue
            try:
                check = hashlib.new(algorithm)
                with path.open("rb") as verify_handle:
                    for chunk in iter(lambda: verify_handle.read(1024 * 1024), b""):
                        check.update(chunk)
                expected = base64.b64decode(encoded.split("?", 1)[0], validate=False)
                if check.digest() == expected:
                    verified = True
                    break
            except (ValueError, OSError):
                continue
        if not verified:
            path.unlink(missing_ok=True)
            raise RegistryError(f"npm integrity verification failed for {artifact.package} {artifact.version}")
        integrity_verified = True
    shasum = (artifact.metadata or {}).get("shasum")
    shasum_verified = False
    if shasum:
        sha1 = hashlib.sha1()
        with path.open("rb") as verify_handle:
            for chunk in iter(lambda: verify_handle.read(1024 * 1024), b""):
                sha1.update(chunk)
        if sha1.hexdigest().lower() != str(shasum).lower():
            path.unlink(missing_ok=True)
            raise RegistryError(f"npm SHA-1 shasum mismatch for {artifact.package} {artifact.version}")
        shasum_verified = True
    artifact.local_path = path
    artifact.sha256 = actual
    artifact.hash_verified = bool(artifact.sha256 and registry_hash_present and (
        integrity_verified or shasum_verified or (artifact.metadata or {}).get("packagetype")
    ))
    return artifact
