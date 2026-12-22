from pathlib import Path

from typer.testing import CliRunner

from packagesentinel import cli


class FakeClient:
    calls = []

    def __init__(self, api_url=None, token=None):
        self.api_url = api_url
        self.token = token

    def analyze(self, ecosystem, package, version=None, run_sandbox=True):
        self.calls.append((ecosystem, package, version, run_sandbox))
        return {
            "report_id": "test-report",
            "ecosystem": ecosystem,
            "package": package,
            "previous_version": "0.9.0",
            "candidate_version": version or "1.0.0",
            "decision": "ALLOW",
            "risk_label": "LOW",
            "risk_score": 0,
            "analysis_complete": True,
        }

    def download_pdf(self, report_id, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_bytes(b"%PDF-test")
        return destination

    def download_json(self, report_id, destination):
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text("{}", encoding="utf-8")
        return destination


def test_packagesentinel_pip_install_routes_to_pypi_gate(monkeypatch, tmp_path):
    FakeClient.calls = []
    monkeypatch.setattr(cli, "PackageSentinelClient", FakeClient)
    result = CliRunner().invoke(
        cli.app,
        ["pip", "install", "pynum", "--output-dir", str(tmp_path)],
    )
    assert result.exit_code == 5, result.output
    assert FakeClient.calls == [("pypi", "pynum", None, True)]
    assert "NOT" in result.output and "installed on this" in result.output
    assert list(tmp_path.glob("*.pdf"))
    assert list(tmp_path.glob("*.json"))


def test_packagesentinel_pip_install_accepts_exact_version(monkeypatch, tmp_path):
    FakeClient.calls = []
    monkeypatch.setattr(cli, "PackageSentinelClient", FakeClient)
    result = CliRunner().invoke(
        cli.app,
        ["pip", "install", "pynum==1.2.3", "--output-dir", str(tmp_path)],
    )
    assert result.exit_code == 5, result.output
    assert FakeClient.calls == [("pypi", "pynum", "1.2.3", True)]


def test_packagesentinel_npm_install_routes_to_npm_gate(monkeypatch, tmp_path):
    FakeClient.calls = []
    monkeypatch.setattr(cli, "PackageSentinelClient", FakeClient)
    result = CliRunner().invoke(
        cli.app,
        ["npm", "install", "is-number", "--output-dir", str(tmp_path)],
    )
    assert result.exit_code == 5, result.output
    assert FakeClient.calls == [("npm", "is-number", None, True)]
    assert "NOT" in result.output and "installed on this" in result.output


def test_packagesentinel_npm_install_accepts_scoped_exact_version(monkeypatch, tmp_path):
    FakeClient.calls = []
    monkeypatch.setattr(cli, "PackageSentinelClient", FakeClient)
    result = CliRunner().invoke(
        cli.app,
        ["npm", "install", "@sample/demo@2.4.1", "--output-dir", str(tmp_path)],
    )
    assert result.exit_code == 5, result.output
    assert FakeClient.calls == [("npm", "@sample/demo", "2.4.1", True)]


def test_scoped_npm_package_name_passes_request_validation():
    from packagesentinel.models import AnalyzeRequest

    request = AnalyzeRequest(ecosystem="npm", package="@sample/demo", version="2.4.1")
    assert request.package == "@sample/demo"


def test_pypi_package_path_is_rejected_by_request_validation():
    import pytest
    from pydantic import ValidationError

    from packagesentinel.models import AnalyzeRequest

    with pytest.raises(ValidationError):
        AnalyzeRequest(ecosystem="pypi", package="../outside")
