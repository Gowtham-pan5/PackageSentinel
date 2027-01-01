"""Known-malicious advisory checks (OSV) before any artifact download.

A version already known to be compromised must BLOCK from advisory evidence
alone -- it must never be downloaded, installed, or executed to "check", and
a registry 404 (release removed after compromise) must not turn into a
generic 502. OSV is the primary source; a tiny bundled seed list covers the
case where OSV is unreachable, and any advisory-check failure is recorded
in the report limitations (fail-open to REVIEW, never silent-clean).
"""
from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field

import requests

from packagesentinel.registry.base import RegistryError
from packagesentinel.registry.common import MAX_REDIRECTS, OSV_ALLOWED_HOSTS, validate_url
from urllib.parse import urljoin

OSV_QUERY_URL = "https://api.osv.dev/v1/query"
ECOSYSTEM_MAP = {"pypi": "PyPI", "npm": "npm"}

# Minimal offline seed: versions confirmed compromised in public advisories.
# This is a fallback for when OSV cannot be reached, not a substitute for
# the OSV query. Keep entries sourced and dated.
KNOWN_COMPROMISED_SEED = {
    ("pypi", "durabletask", "1.4.1"): "PYSEC-2026-207",
    ("pypi", "durabletask", "1.4.2"): "PYSEC-2026-207",
    ("pypi", "durabletask", "1.4.3"): "PYSEC-2026-207",
}

# Phrases in the advisory *summary* indicating the release itself is
# malicious. Ordinary CVE summaries/details routinely mention "malicious
# input/attacker" -- scanning details for bare words BLOCKed clean
# requests 2.32.4 (GHSA temp-file vuln) in live testing.
_MALICIOUS_SUMMARY_PHRASES = (
    "malicious code in", "malicious package", "contain malicious",
    "contains malicious", "compromised maintainer", "compromised release",
    "compromised account", "supply chain attack", "supply-chain attack",
    "credential theft campaign", "malicious versions",
)

_cache: dict[tuple[str, str, str], tuple[float, "AdvisoryResult"]] = {}
_cache_lock = threading.Lock()
CACHE_TTL_SECONDS = 3600
# Circuit breaker: if OSV is unreachable, don't pay the full timeout on
# every candidate+predecessor check (observed ~65s/scan when OSV timed
# out). During the cooldown, checks return the seed result + error fast.
_osv_down_until = 0.0
OSV_COOLDOWN_SECONDS = 300


def _reset_advisory_state_for_tests() -> None:
    global _osv_down_until
    with _cache_lock:
        _cache.clear()
        _osv_down_until = 0.0


@dataclass
class Advisory:
    id: str
    summary: str = ""
    aliases: list[str] = field(default_factory=list)
    malicious: bool = False
    source: str = "osv"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "summary": self.summary,
            "aliases": self.aliases,
            "malicious": self.malicious,
            "source": self.source,
            "url": f"https://osv.dev/vulnerability/{self.id}",
        }


@dataclass
class AdvisoryResult:
    ecosystem: str
    package: str
    version: str
    checked: bool
    advisories: list[Advisory] = field(default_factory=list)
    error: str | None = None

    @property
    def malicious_advisories(self) -> list[Advisory]:
        return [a for a in self.advisories if a.malicious]

    @property
    def is_known_malicious(self) -> bool:
        return bool(self.malicious_advisories)

    def to_dict(self) -> dict:
        return {
            "ecosystem": self.ecosystem,
            "package": self.package,
            "version": self.version,
            "checked": self.checked,
            "error": self.error,
            "advisories": [a.to_dict() for a in self.advisories],
            "known_malicious": self.is_known_malicious,
        }


def _is_malicious(vuln: dict) -> bool:
    vuln_id = str(vuln.get("id") or "")
    aliases = [str(a) for a in vuln.get("aliases") or []]
    if vuln_id.startswith("MAL-") or any(a.startswith("MAL-") for a in aliases):
        return True
    database_specific = vuln.get("database_specific") or {}
    if str(database_specific.get("severity") or "").lower() == "malicious":
        return True
    # PYSEC/GHSA entries describe ordinary vulnerabilities too; only treat
    # them as known-malicious when the summary says the release itself is
    # malicious/compromised (e.g. PYSEC-2026-207 durabletask).
    summary = str(vuln.get("summary") or "").lower()
    return any(phrase in summary for phrase in _MALICIOUS_SUMMARY_PHRASES)


def parse_osv_response(payload: dict) -> list[Advisory]:
    advisories: list[Advisory] = []
    seen_ids: set[str] = set()
    for vuln in (payload or {}).get("vulns") or []:
        if not isinstance(vuln, dict) or not vuln.get("id"):
            continue
        # OSV returns the same campaign under MAL- and PYSEC- ids with
        # cross-aliases; keep one evidence entry per campaign.
        ids = {str(vuln["id"])} | {str(a) for a in vuln.get("aliases") or []}
        if ids & seen_ids:
            continue
        seen_ids |= ids
        advisories.append(Advisory(
            id=str(vuln["id"]),
            summary=str(vuln.get("summary") or "")[:500],
            aliases=[str(a) for a in vuln.get("aliases") or []],
            malicious=_is_malicious(vuln),
            source="osv",
        ))
    return advisories


def _seed_advisory(ecosystem: str, package: str, version: str) -> Advisory | None:
    advisory_id = KNOWN_COMPROMISED_SEED.get((ecosystem, package.lower(), version))
    if not advisory_id:
        return None
    return Advisory(
        id=advisory_id,
        summary=f"{package} {version} is listed as a compromised/malicious release in {advisory_id}.",
        malicious=True,
        source="bundled-seed",
    )


def check_advisory(
    ecosystem: str,
    package: str,
    version: str,
    timeout: int = 10,
    attempts: int = 3,
    session: requests.Session | None = None,
    use_cache: bool = True,
) -> AdvisoryResult:
    """Query OSV for one exact package version. Never raises."""
    ecosystem = ecosystem.lower()
    cache_key = (ecosystem, package.lower(), version)
    if use_cache:
        with _cache_lock:
            cached = _cache.get(cache_key)
            if cached and time.monotonic() - cached[0] < CACHE_TTL_SECONDS:
                return cached[1]

    osv_ecosystem = ECOSYSTEM_MAP.get(ecosystem)
    if osv_ecosystem is None:
        result = AdvisoryResult(ecosystem, package, version, checked=False,
                                error=f"unsupported ecosystem {ecosystem!r}")
        return result

    if time.monotonic() < _osv_down_until:
        seed = _seed_advisory(ecosystem, package, version)
        return AdvisoryResult(
            ecosystem, package, version, checked=False,
            advisories=[seed] if seed else [],
            error="OSV advisory check skipped: OSV unreachable (circuit breaker cooldown)",
        )
    payload = {"version": version, "package": {"name": package, "ecosystem": osv_ecosystem}}
    http = session or requests.Session()
    last_error: str | None = None
    for attempt in range(max(1, attempts)):
        try:
            # Fixed OSV endpoint, still guard-validated; redirects are
            # followed manually with each hop re-validated against the
            # api.osv.dev allowlist (no DNS resolve-and-pin: rebinding
            # of the allowlisted host remains a documented TOCTOU gap).
            url = validate_url(OSV_QUERY_URL, allowed_hosts=OSV_ALLOWED_HOSTS,
                               allowed_suffixes=(), kind="advisory")
            for _hop in range(MAX_REDIRECTS + 1):
                try:
                    response = http.post(url, json=payload, timeout=timeout,
                                         allow_redirects=False)
                except TypeError:  # minimal test doubles without the kwarg
                    response = http.post(url, json=payload, timeout=timeout)
                if getattr(response, "status_code", 200) not in (301, 302, 303, 307, 308):
                    break
                location = (getattr(response, "headers", {}) or {}).get("Location")
                if not location:
                    raise requests.RequestException("OSV redirect without Location")
                url = validate_url(urljoin(url, location),
                                   allowed_hosts=OSV_ALLOWED_HOSTS,
                                   allowed_suffixes=(), kind="advisory")
            else:
                raise requests.RequestException("too many OSV redirects")
            content = getattr(response, "content", b"") or b""
            if len(content) > 5 * 1024 * 1024:
                raise ValueError("OSV response exceeds 5 MiB cap")
            if response.status_code in (408, 425, 429, 500, 502, 503, 504) and attempt < attempts - 1:
                time.sleep(min(4.0, 0.5 * (2 ** attempt)))
                continue
            response.raise_for_status()
            globals()["_osv_down_until"] = 0.0
            advisories = parse_osv_response(response.json())
            result = AdvisoryResult(ecosystem, package, version, checked=True,
                                    advisories=advisories)
            break
        except (requests.RequestException, ValueError, RegistryError) as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            if attempt < attempts - 1:
                time.sleep(min(4.0, 0.5 * (2 ** attempt)))
                continue
            globals()["_osv_down_until"] = time.monotonic() + OSV_COOLDOWN_SECONDS
            # OSV unreachable: fall back to the bundled seed so a known
            # compromised version still BLOCKs, and record the failure.
            seed = _seed_advisory(ecosystem, package, version)
            result = AdvisoryResult(
                ecosystem, package, version, checked=False,
                advisories=[seed] if seed else [],
                error=f"OSV advisory check failed: {last_error}",
            )
            break
    else:  # pragma: no cover
        result = AdvisoryResult(ecosystem, package, version, checked=False, error=last_error)

    if use_cache:
        with _cache_lock:
            _cache[cache_key] = (time.monotonic(), result)
    return result
