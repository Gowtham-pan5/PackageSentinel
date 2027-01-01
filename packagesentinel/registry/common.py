from __future__ import annotations

import base64
import hashlib
import ipaddress
import re
import time
from pathlib import Path, PureWindowsPath
from urllib.parse import unquote, urljoin, urlparse

import requests
from packaging.version import InvalidVersion, Version

from .base import RegistryError, ReleaseArtifact


SESSION = requests.Session()
SESSION.headers.update({"User-Agent": "PackageSentinel-Research/0.1 (+defensive-package-analysis)"})


RETRYABLE_STATUS = {408, 425, 429, 500, 502, 503, 504}
REDIRECT_STATUS = {301, 302, 303, 307, 308}
MAX_REDIRECTS = 5
# Artifact/metadata hosts are allowlisted: registry metadata is untrusted
# input, and a compromised/malicious entry must not turn the worker into an
# SSRF client against localhost, LAN services or cloud metadata endpoints.
ALLOWED_HOSTS = {"files.pythonhosted.org", "pypi.org", "registry.npmjs.org", "registry.yarnpkg.com"}
ALLOWED_HOST_SUFFIXES = (".pythonhosted.org", ".npmjs.org")


def validate_registry_url(url: str, *, artifact: bool = False) -> str:
    """Validate a registry-supplied URL before any request is made.

    Requires HTTPS, an allowlisted registry host, no embedded credentials,
    and rejects localhost/.local names plus any literal IP that is not a
    public (global) address -- covering loopback, RFC1918, link-local
    (incl. 169.254.169.254 cloud metadata), reserved and multicast ranges.
    Hostnames are additionally constrained by the allowlist, so DNS names
    outside the registries can never be reached through this path.
    """
    if not url or any(ch in url for ch in "\x00\r\n "):
        raise RegistryError("Registry URL is empty or contains illegal characters")
    parsed = urlparse(url)
    if parsed.scheme != "https":
        raise RegistryError(f"Refusing non-HTTPS registry URL: {parsed.scheme or '(none)'}")
    if parsed.username or parsed.password:
        raise RegistryError("Refusing registry URL with embedded credentials")
    host = (parsed.hostname or "").lower().rstrip(".")
    if not host:
        raise RegistryError("Registry URL has no host")
    try:
        port = parsed.port
    except ValueError:
        raise RegistryError("Registry URL has an invalid port") from None
    if port not in (None, 443):
        raise RegistryError("Refusing registry URL with non-standard port")
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        raise RegistryError(f"Refusing local registry host: {host}")
    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        ip = None
    if ip is not None and not ip.is_global:
        raise RegistryError(f"Refusing non-public registry IP: {host}")
    if host not in ALLOWED_HOSTS and not host.endswith(ALLOWED_HOST_SUFFIXES):
        kind = "artifact" if artifact else "registry"
        raise RegistryError(f"Refusing {kind} URL on non-allowlisted host: {host}")
    return url


def _get_validated(url: str, *, artifact: bool = False, **kwargs):
    """GET with manual redirect handling: every redirect target is
    re-validated, so an allowlisted host cannot bounce us to a private one."""
    current = validate_registry_url(url, artifact=artifact)
    for _ in range(MAX_REDIRECTS + 1):
        response = SESSION.get(current, allow_redirects=False, **kwargs)
        if response.status_code not in REDIRECT_STATUS:
            return response
        location = response.headers.get("Location")
        response.close()
        if not location:
            raise RegistryError("Registry redirect without Location header")
        current = validate_registry_url(urljoin(current, location), artifact=artifact)
    raise RegistryError(f"Too many registry redirects (>{MAX_REDIRECTS})")


def safe_artifact_filename(filename: str) -> str:
    """Reject registry-supplied filenames that could escape the job dir."""
    name = filename or ""
    if not name or name in (".", ".."):
        raise RegistryError("Artifact filename is empty or invalid")
    if any(ch in name for ch in "\x00/\\") or any(ord(ch) < 32 for ch in name):
        raise RegistryError(f"Refusing artifact filename with path separators/control chars: {name!r}")
    win = PureWindowsPath(name)
    if win.drive or win.is_absolute() or Path(name).is_absolute():
        raise RegistryError(f"Refusing absolute artifact filename: {name!r}")
    return name


def _backoff(attempt: int) -> None:
    time.sleep(min(4.0, 0.5 * (2 ** attempt)))


def get_json(url: str, timeout: int = 25, attempts: int = 3) -> dict:
    """GET JSON with retry/backoff on transient failures only.

    Registry metadata fetches intermittently time out (observed with npm);
    a single attempt turned that into a failed scan. 4xx responses such as
    404 (removed release) are not retried.
    """
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            response = _get_validated(url, timeout=timeout, headers={"Accept": "application/json"})
            if response.status_code in RETRYABLE_STATUS and attempt < attempts - 1:
                _backoff(attempt)
                continue
            response.raise_for_status()
            return response.json()
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_exc = exc
            if attempt < attempts - 1:
                _backoff(attempt)
                continue
        except (requests.RequestException, ValueError) as exc:
            raise RegistryError(f"Registry request failed for {url}: {exc}") from exc
    raise RegistryError(f"Registry request failed for {url}: {last_exc}") from last_exc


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


def download_artifact(artifact: ReleaseArtifact, destination: Path, max_bytes: int, timeout: int = 60,
                      attempts: int = 3) -> ReleaseArtifact:
    last_exc: Exception | None = None
    for attempt in range(max(1, attempts)):
        try:
            return _download_artifact_once(artifact, destination, max_bytes, timeout)
        except (requests.Timeout, requests.ConnectionError) as exc:
            last_exc = exc
            if attempt < attempts - 1:
                _backoff(attempt)
                continue
            raise RegistryError(
                f"Artifact download failed for {artifact.package} {artifact.version}: {exc}"
            ) from exc
    raise RegistryError(f"Artifact download failed for {artifact.package} {artifact.version}: {last_exc}")


def _download_artifact_once(artifact: ReleaseArtifact, destination: Path, max_bytes: int, timeout: int) -> ReleaseArtifact:
    destination.mkdir(parents=True, exist_ok=True)
    # Registry-supplied filenames must never escape the job directory.
    safe_filename = safe_artifact_filename(artifact.filename)
    base = destination.resolve()
    path = (base / safe_filename).resolve()
    if path.parent != base:
        raise RegistryError("Artifact destination escapes the job directory")
    digest = hashlib.sha256()
    total = 0
    try:
        with _get_validated(artifact.url, artifact=True, stream=True, timeout=timeout) as response:
            if response.status_code in RETRYABLE_STATUS:
                raise requests.ConnectionError(f"HTTP {response.status_code} from registry")
            response.raise_for_status()
            declared = response.headers.get("Content-Length")
            if declared is not None:
                try:
                    declared_len = int(declared)
                except (TypeError, ValueError):
                    declared_len = -1
                if declared_len > max_bytes:
                    raise RegistryError(
                        f"Artifact exceeds configured size limit ({max_bytes} bytes)")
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
    # Capture registry-provided digests BEFORE artifact.sha256 is replaced by
    # the locally calculated hash. A local hash alone never verifies anything.
    registry_sha256 = artifact.sha256
    shasum = (artifact.metadata or {}).get("shasum")
    registry_digest_present = bool(registry_sha256 or artifact.expected_integrity or shasum)
    sha256_verified = False
    if registry_sha256:
        if registry_sha256.lower() != actual.lower():
            artifact.metadata = {**(artifact.metadata or {}),
                                 "registry_digest_present": True,
                                 "registry_digest_verified": False,
                                 "local_sha256": actual}
            artifact.hash_verified = False
            path.unlink(missing_ok=True)
            raise RegistryError(f"SHA-256 mismatch for {artifact.package} {artifact.version}")
        sha256_verified = True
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
    registry_digest_verified = bool(sha256_verified or integrity_verified or shasum_verified)
    artifact.metadata = {**(artifact.metadata or {}),
                         "registry_digest_present": registry_digest_present,
                         "registry_digest_verified": registry_digest_verified,
                         "local_sha256": actual}
    if registry_sha256:
        artifact.metadata["registry_sha256"] = registry_sha256
    artifact.local_path = path
    artifact.sha256 = actual
    # Verified ONLY when a registry-provided digest actually matched.
    # Metadata such as packagetype, or a locally computed hash, is not proof.
    artifact.hash_verified = registry_digest_verified
    return artifact
