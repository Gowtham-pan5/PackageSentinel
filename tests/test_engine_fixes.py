import tarfile
from io import BytesIO

import requests

from packagesentinel.analysis.advisory import check_advisory, parse_osv_response
from packagesentinel.analysis.archive import normalize_archive_path, read_archive_text_with_stats
from packagesentinel.analysis.diff import dependency_diff
from packagesentinel.analysis.risk import calculate_risk, score_findings
from packagesentinel.analysis.static_analyzer import analyze_files
from packagesentinel.analysis.archive import SourceFile
from packagesentinel.models import Finding
from packagesentinel.registry.npm import previous_stable_version as npm_previous_stable
from packagesentinel.registry.pypi import (
    PyPIRegistry,
    parse_requires_dist,
    previous_stable_version as pypi_previous_stable,
)


def _finding(rule="PS-X", score=16, severity="high", introduced=True, snippet="x", path="pkg/a.py"):
    return Finding(
        rule_id=rule, title="t", severity=severity, confidence="medium",
        description="d", potential_impact="i", file_path=path, line_number=1,
        code_snippet=snippet, introduced_in_candidate=introduced,
        source="static", score=score,
    )


# --- credential rule -------------------------------------------------------

def test_credential_rule_ignores_bare_word_credential():
    files = [SourceFile("pkg/a.py",
                        "creds = grpc.ssl_channel_credentials()\n"
                        "x = credential=options.credential\n"
                        "# credentials are handled by the caller\n")]
    findings, _ = analyze_files(files, "pypi")
    assert [f for f in findings if f.rule_id == "PS-CREDENTIAL-PATH"] == []


def test_credential_rule_matches_real_secret_paths():
    files = [SourceFile("pkg/a.py",
                        "open(os.path.expanduser('~/.ssh/id_rsa'))\n"
                        "open('~/.aws/credentials')\n"
                        "open('~/.netrc')\n")]
    findings, _ = analyze_files(files, "pypi")
    hits = [f for f in findings if f.rule_id == "PS-CREDENTIAL-PATH"]
    assert len(hits) == 3
    assert all(f.severity == "high" for f in hits)


def test_non_runtime_dirs_excluded_from_scoring():
    files = [
        SourceFile("pkg/third_party/lib/tool.py", "import os\nos.system('x')\n"),
        SourceFile("pkg/tests/test_a.py", "import os\nos.system('x')\n"),
        SourceFile("pkg/core.py", "import os\nos.system('x')\n"),
    ]
    findings, stats = analyze_files(files, "pypi")
    assert [f.file_path for f in findings] == ["pkg/core.py"]
    assert stats["files_excluded_non_runtime"] == 2


# --- risk scoring ----------------------------------------------------------

def test_persistent_findings_do_not_block():
    # requests-style: two persistent high findings must not score 50.
    findings = [
        _finding(rule="PS-CREDENTIAL-PATH", snippet="netrc a", introduced=False),
        _finding(rule="PS-CREDENTIAL-PATH", snippet="netrc b", introduced=False),
    ]
    result = calculate_risk(findings, {}, {})
    assert result["risk_score"] < 35
    assert result["decision"] == "REVIEW"  # missing evidence, not BLOCK


def test_many_persistent_findings_capped_per_rule():
    findings = [
        _finding(rule="PS-CREDENTIAL-PATH", snippet=f"line {i}", introduced=False)
        for i in range(129)
    ]
    score, breakdown = score_findings(findings)
    assert score <= 8
    assert breakdown["PS-CREDENTIAL-PATH"]["persistent_contribution"] <= 8


def test_introduced_findings_full_weight_with_per_rule_cap():
    findings = [
        _finding(rule="PS-PY-SUBPROCESS", snippet=f"call {i}", introduced=True)
        for i in range(20)
    ]
    score, breakdown = score_findings(findings)
    assert breakdown["PS-PY-SUBPROCESS"]["introduced_contribution"] == 40
    assert score == 40


def test_identical_findings_deduped_in_scoring():
    findings = [_finding(snippet="same line") for _ in range(10)]
    score, _ = score_findings(findings)
    assert score == 16


def test_introduced_malicious_combination_still_blocks():
    findings = [
        _finding(rule="PS-PY-EXEC", score=18, snippet="eval(x)"),
        _finding(rule="PS-PY-SUBPROCESS", score=16, snippet="os.system(x)"),
        _finding(rule="PS-CREDENTIAL-PATH", score=16, snippet="open('~/.ssh/id_rsa')"),
        _finding(rule="PS-OBFUSCATION", score=9, severity="medium", snippet="base64.b64decode(x)"),
        _finding(rule="PS-NETWORK", score=8, severity="medium", snippet="requests.post(url)"),
        _finding(rule="PS-NPM-LIFECYCLE", score=12, severity="medium", snippet="postinstall"),
    ]
    result = calculate_risk(findings, {}, {})
    assert result["risk_score"] >= 70
    assert result["decision"] == "BLOCK"


# --- dependency parsing / diff ---------------------------------------------

def test_dependency_diff_normalizes_names():
    result = dependency_diff(
        {"charset-normalizer<4,>=2": "charset-normalizer<4,>=2"},
        {"charset_normalizer": "<4,>=2"},
    )
    # Old-style key is not a plain name; canonical plain-name diff is clean:
    result = dependency_diff({"charset-normalizer": "<4,>=2"}, {"charset_normalizer": "<4,>=2"})
    assert result["added"] == {}
    assert result["removed"] == {}
    assert result["changed"] == {}


def test_parse_requires_dist_plain_vs_extras():
    plain, extras, details = parse_requires_dist([
        "grpcio",
        "charset-normalizer<4,>=2",
        "opentelemetry-api>=1.0.0; extra == \"opentelemetry\"",
        "typing-extensions~=4.12; python_version < \"3.13\"",
    ])
    assert set(plain) == {"grpcio", "charset-normalizer", "typing-extensions"}
    assert plain["charset-normalizer"] == "<4,>=2"
    assert set(extras) == {"opentelemetry-api"}
    assert any(d["extra_gated"] for d in details)


# --- predecessor selection ---------------------------------------------------

def test_pypi_previous_stable_skips_dev_and_removed():
    releases = {
        "1.3.0": [{"filename": "a.whl"}],
        "1.4.0.dev34": [{"filename": "a.whl"}],
        "1.4.0": [{"filename": "a.whl"}],
        "1.4.1": [],  # removed
    }
    assert pypi_previous_stable(releases, "1.4.0") == "1.3.0"
    assert pypi_previous_stable(releases, "1.4.0.dev34") == "1.3.0"
    assert pypi_previous_stable(["1.0.0", "1.1.0rc1", "1.1.0"], "1.1.0") == "1.0.0"


def test_npm_previous_stable_skips_prerelease():
    versions = ["1.0.0", "1.1.0-beta.1", "1.1.0", "1.2.0-alpha"]
    assert npm_previous_stable(versions, "1.1.0") == "1.0.0"
    assert npm_previous_stable(versions, "1.2.0-alpha") == "1.1.0"


def test_pypi_choose_file_prefers_wheels_over_sdist():
    registry = PyPIRegistry()
    files = [
        {"filename": "grpcio-1.86.1.tar.gz", "packagetype": "sdist", "url": "https://x/sdist"},
        {"filename": "grpcio-1.86.1-cp312-cp312-manylinux2014_x86_64.whl",
         "packagetype": "bdist_wheel", "url": "https://x/wheel"},
    ]
    assert registry._choose_file(files)["filename"].endswith(".whl")
    files.append({"filename": "pkg-1.0-py3-none-any.whl", "packagetype": "bdist_wheel",
                  "url": "https://x/any"})
    assert registry._choose_file(files)["filename"].endswith("none-any.whl")


# --- archive handling --------------------------------------------------------

def test_normalize_archive_path_strips_versioned_top_dir():
    assert normalize_archive_path("grpcio-1.86.1/src/python/grpcio/x.py") == "src/python/grpcio/x.py"
    assert normalize_archive_path("durabletask-1.4.0/durabletask/a.py") == "durabletask/a.py"
    assert normalize_archive_path("package/index.js") == "package/index.js"
    assert normalize_archive_path("my-package/module.py") == "my-package/module.py"


def test_archive_stats_count_binary_without_warning(tmp_path):
    archive_path = tmp_path / "sample.tar.gz"
    with tarfile.open(archive_path, "w:gz") as tar:
        for name, data in [
            ("pkg-1.0/pkg/good.py", b"print('ok')"),
            ("pkg-1.0/pkg/native.so", b"\x7fELF binary"),
            ("pkg-1.0/pkg/big.py", b"x" * (2 * 1024 * 1024 + 10)),
        ]:
            info = tarfile.TarInfo(name)
            info.size = len(data)
            tar.addfile(info, BytesIO(data))
    files, warnings, stats = read_archive_text_with_stats(str(archive_path))
    assert [f.path for f in files] == ["pkg/good.py"]
    assert stats["skipped_binary_files"] == 1
    assert stats["skipped_oversized_text_files"] == 1
    assert any("oversized text" in w for w in warnings)
    assert not any("native.so" in w for w in warnings)


# --- advisory parsing (mock, no network) -------------------------------------

def test_parse_osv_malicious_vs_ordinary_vuln():
    payload = {"vulns": [
        {"id": "PYSEC-2026-207", "aliases": ["MAL-2026-4174"],
         "summary": "durabletask versions were compromised and contained malicious code"},
        {"id": "PYSEC-2024-1", "summary": "Denial of service via crafted input",
         "details": "A malicious attacker can crash the parser with crafted input."},
        {"id": "GHSA-xxxx", "summary": "Insecure temp file reuse",
         "details": "An attacker with a malicious URL can leak credentials."},
        {"id": "MAL-2025-123", "summary": "Malicious package"},
    ]}
    advisories = parse_osv_response(payload)
    by_id = {a.id: a for a in advisories}
    assert by_id["PYSEC-2026-207"].malicious is True
    assert by_id["MAL-2025-123"].malicious is True
    assert by_id["PYSEC-2024-1"].malicious is False
    assert by_id["GHSA-xxxx"].malicious is False
    # MAL/PYSEC alias pair for one campaign dedupes to a single entry.
    assert len([a for a in advisories if a.malicious]) == 2


class _FakeResponse:
    status_code = 200

    def __init__(self, payload):
        self._payload = payload

    def raise_for_status(self):
        return None

    def json(self):
        return self._payload


class _FakeSession:
    def __init__(self, payload=None, exc=None):
        self.payload = payload or {}
        self.exc = exc
        self.calls = 0

    def post(self, url, json=None, timeout=None):
        self.calls += 1
        if self.exc:
            raise self.exc
        return _FakeResponse(self.payload)


def test_check_advisory_malicious_from_osv():
    session = _FakeSession({"vulns": [{"id": "MAL-2026-1", "summary": "Malicious"}]})
    result = check_advisory("pypi", "evilpkg", "1.0.0", session=session, use_cache=False)
    assert result.checked is True
    assert result.is_known_malicious is True


def test_check_advisory_seed_fallback_when_osv_unreachable():
    session = _FakeSession(exc=requests.ConnectionError("down"))
    result = check_advisory("pypi", "durabletask", "1.4.1",
                            session=session, use_cache=False, attempts=1)
    assert result.checked is False
    assert result.error is not None
    assert result.is_known_malicious is True
    assert result.malicious_advisories[0].id == "PYSEC-2026-207"


def test_check_advisory_failure_without_seed_is_not_clean():
    session = _FakeSession(exc=requests.ConnectionError("down"))
    result = check_advisory("pypi", "somepkg", "1.0.0",
                            session=session, use_cache=False, attempts=1)
    assert result.checked is False
    assert result.is_known_malicious is False
    assert result.error is not None


def test_advisory_circuit_breaker_fails_fast():
    from packagesentinel.analysis import advisory as advisory_module

    advisory_module._reset_advisory_state_for_tests()
    try:
        failing = _FakeSession(exc=requests.ConnectionError("down"))
        first = check_advisory("pypi", "pkg-a", "1.0.0", session=failing,
                               use_cache=False, attempts=1)
        assert first.checked is False and failing.calls == 1
        second_session = _FakeSession({"vulns": []})
        second = check_advisory("pypi", "pkg-b", "1.0.0", session=second_session,
                                use_cache=False, attempts=1)
        # Breaker open: OSV not called again, seed still applied.
        assert second_session.calls == 0
        assert second.checked is False
        seeded = check_advisory("pypi", "durabletask", "1.4.2",
                                session=second_session, use_cache=False, attempts=1)
        assert seeded.is_known_malicious is True
    finally:
        advisory_module._reset_advisory_state_for_tests()
