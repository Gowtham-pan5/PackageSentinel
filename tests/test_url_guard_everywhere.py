"""URL guard coverage for resolver, advisory and wheelhouse (mocked)."""
import asyncio
import subprocess

import httpx
import pytest
import requests

from packagesentinel.analysis import advisory as advisory_module
from packagesentinel.analysis.advisory import check_advisory
from packagesentinel.analyzer.dependency_resolver import TransitiveDependencyResolver
from packagesentinel.registry.base import RegistryError
from packagesentinel.registry.common import (
    OSV_ALLOWED_HOSTS, validate_registry_url, validate_url,
)
from packagesentinel.sandbox.wheelhouse import (
    build_npm_wheelhouse, build_pypi_wheelhouse, validate_package_spec,
)


@pytest.mark.parametrize("url", [
    "https://pypi.org/pypi/requests/json",
    "https://files.pythonhosted.org/packages/x.whl",
    "https://registry.npmjs.org/express",
    "https://registry.yarnpkg.com/express",
])
def test_valid_registry_urls_pass(url):
    assert validate_registry_url(url) == url


def test_valid_osv_url_passes():
    url = "https://api.osv.dev/v1/query"
    assert validate_url(url, allowed_hosts=OSV_ALLOWED_HOSTS,
                        allowed_suffixes=(), kind="advisory") == url


@pytest.mark.parametrize("url", [
    "https://0x7f000001/x", "https://2130706433/x", "https://0177.0.0.1/x",
    "https://127.1/x", "https://169.254.169.254/latest/meta-data",
    "https://[::1]/x", "https://pypi.org.evil.com/x",
    "https://xn--pypi-9ua.org/x", "https://pypi%2eorg/x",
    "https://user:pw@pypi.org/x", "https://pypi.org:8443/x",
    "http://pypi.org/x", "https://pypí.org/x", "https://evil.com/x",
])
def test_malicious_urls_rejected(url):
    with pytest.raises(RegistryError):
        validate_registry_url(url)


def _resolver(handler):
    return TransitiveDependencyResolver(transport=httpx.MockTransport(handler))


def test_resolver_rejects_private_base_url_without_request():
    calls = []
    def handler(request):
        calls.append(str(request.url))
        return httpx.Response(200, json={})
    resolver = _resolver(handler)
    resolver.pypi_base_url = "https://169.254.169.254"
    with pytest.raises(RegistryError):
        asyncio.run(resolver._fetch_json(
            resolver._client(), "https://169.254.169.254/pkg/json"))
    assert calls == []


def test_resolver_redirect_to_private_rejected():
    seen = []
    def handler(request):
        seen.append(str(request.url))
        return httpx.Response(302, headers={
            "Location": "https://169.254.169.254/latest/meta-data"})
    resolver = _resolver(handler)
    with pytest.raises(RegistryError):
        asyncio.run(resolver._fetch_json(
            resolver._client(), "https://pypi.org/pypi/pkg/json"))
    assert seen == ["https://pypi.org/pypi/pkg/json"]  # target never requested


def test_resolver_allowlisted_redirect_followed():
    def handler(request):
        if "pypi.org" in str(request.url):
            return httpx.Response(302, headers={
                "Location": "https://files.pythonhosted.org/pkg.json"})
        return httpx.Response(200, json={"ok": True})
    resolver = _resolver(handler)
    data = asyncio.run(resolver._fetch_json(
        resolver._client(), "https://pypi.org/pypi/pkg/json"))
    assert data == {"ok": True}


class _RedirectSession:
    def __init__(self):
        self.urls = []
    def post(self, url, json=None, timeout=None, allow_redirects=True):
        self.urls.append(url)
        resp = requests.Response()
        resp.status_code = 302
        resp.headers["Location"] = "https://169.254.169.254/latest/meta-data"
        return resp


def test_advisory_redirect_to_private_not_followed():
    advisory_module._reset_advisory_state_for_tests()
    try:
        session = _RedirectSession()
        result = check_advisory("pypi", "somepkg", "1.0.0", session=session,
                                use_cache=False, attempts=1)
        assert result.checked is False
        assert session.urls == ["https://api.osv.dev/v1/query"]
    finally:
        advisory_module._reset_advisory_state_for_tests()


@pytest.mark.parametrize("name,version,eco", [
    ("--index-url=https://evil.example", "1.0", "pypi"),
    ("-rrequirements.txt", "1.0", "pypi"),
    ("https://evil.example/pkg.whl", "1.0", "pypi"),
    ("pkg;rm -rf /", "1.0", "pypi"),
    ("pkg", "--upload-pack=touch", "pypi"),
    ("--registry=https://evil.example", "1.0", "npm"),
    ("pkg", "1.0;curl evil", "npm"),
])
def test_wheelhouse_spec_injection_rejected(name, version, eco):
    assert validate_package_spec(name, version, eco) is not None


def test_wheelhouse_valid_specs_and_registry_pinning(tmp_path):
    assert validate_package_spec("requests", "2.32.4", "pypi") is None
    assert validate_package_spec("@scope/pkg", "1.0.0", "npm") is None
    cmds = []
    def runner(cmd, capture_output, text, timeout, check):
        cmds.append(cmd)
        return subprocess.CompletedProcess(cmd, 1, "", "nope")
    class Node:
        name, version, metadata, ecosystem = "requests", "2.32.4", {}, "pypi"
    build_pypi_wheelhouse([Node()], tmp_path, runner=runner)
    assert "--index-url" in cmds[0] and "https://pypi.org/simple" in cmds[0]
    assert cmds[0][-1] == "requests==2.32.4"


def test_wheelhouse_injection_never_reaches_subprocess(tmp_path):
    calls = []
    def runner(cmd, capture_output, text, timeout, check):
        calls.append(cmd)
        return subprocess.CompletedProcess(cmd, 0, "", "")
    class Node:
        name = "--index-url=https://evil.example"
        version, metadata, ecosystem = "1.0", {}, "pypi"
    result = build_pypi_wheelhouse([Node()], tmp_path, runner=runner)
    assert calls == []
    assert result.status == "incomplete"
    assert "Refusing unsafe" in result.entries[0].error
