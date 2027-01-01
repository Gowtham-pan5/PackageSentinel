"""Download/URL/hash security: all network access is mocked."""
from __future__ import annotations

import hashlib

import pytest

from packagesentinel.registry import common
from packagesentinel.registry.base import RegistryError, ReleaseArtifact

BODY = b"fake-artifact-bytes"


class FakeResponse:
    def __init__(self, status_code=200, body=BODY, headers=None, json_data=None):
        self.status_code = status_code
        self._body = body
        self.headers = headers or {}
        self._json = json_data or {}

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def close(self):
        pass

    def raise_for_status(self):
        if self.status_code >= 400:
            raise common.requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size=8192):
        yield self._body

    def json(self):
        return self._json


def artifact(**kw):
    base = dict(ecosystem="pypi", package="demo", version="1.0.0",
                url="https://files.pythonhosted.org/packages/demo-1.0.0.tar.gz",
                filename="demo-1.0.0.tar.gz")
    base.update(kw)
    return ReleaseArtifact(**base)


@pytest.fixture
def mock_get(monkeypatch):
    calls = []

    def install(handler):
        def fake_get(url, **kwargs):
            calls.append((url, kwargs))
            return handler(url)
        monkeypatch.setattr(common.SESSION, "get", fake_get)
        return calls
    return install


@pytest.mark.parametrize("name", ["../evil.tar.gz", "..\\evil.tar.gz", "/etc/passwd",
                                  "C:\\evil.tar.gz", "a/b.tar.gz", "evil\x00.tar.gz", "..", ""])
def test_traversal_filenames_rejected(name, tmp_path, mock_get):
    mock_get(lambda url: FakeResponse())
    with pytest.raises(RegistryError):
        common.download_artifact(artifact(filename=name), tmp_path, max_bytes=10_000)
    assert list(tmp_path.iterdir()) == []


@pytest.mark.parametrize("url", [
    "http://files.pythonhosted.org/x.tar.gz",           # plain HTTP
    "https://127.0.0.1/x.tar.gz",                        # loopback
    "https://10.0.0.5/x.tar.gz",                         # RFC1918
    "https://192.168.1.10/x.tar.gz",                     # RFC1918
    "https://169.254.169.254/latest/meta-data/",         # cloud metadata
    "https://[::1]/x.tar.gz",                            # IPv6 loopback
    "https://localhost/x.tar.gz",
    "https://evil.example.com/x.tar.gz",                 # not allowlisted
    "https://files.pythonhosted.org.evil.com/x.tar.gz",  # suffix spoof
    "https://user:pass@files.pythonhosted.org/x.tar.gz",  # credentials
])
def test_malicious_artifact_urls_rejected(url, tmp_path, mock_get):
    calls = mock_get(lambda u: FakeResponse())
    with pytest.raises(RegistryError):
        common.download_artifact(artifact(url=url), tmp_path, max_bytes=10_000)
    assert calls == []  # rejected before any request


def test_redirect_to_private_host_rejected(tmp_path, mock_get):
    def handler(url):
        return FakeResponse(status_code=302,
                            headers={"Location": "https://169.254.169.254/latest/meta-data/"})
    calls = mock_get(handler)
    with pytest.raises(RegistryError):
        common.download_artifact(artifact(), tmp_path, max_bytes=10_000)
    assert len(calls) == 1  # redirect target never requested
    assert list(tmp_path.iterdir()) == []


def test_redirect_within_allowlist_followed(tmp_path, mock_get):
    def handler(url):
        if "pypi.org" in url:
            return FakeResponse(status_code=302,
                                headers={"Location": "https://files.pythonhosted.org/packages/demo-1.0.0.tar.gz"})
        return FakeResponse()
    mock_get(handler)
    art = artifact(url="https://pypi.org/packages/demo-1.0.0.tar.gz",
                   sha256=hashlib.sha256(BODY).hexdigest())
    result = common.download_artifact(art, tmp_path, max_bytes=10_000)
    assert result.hash_verified is True


def test_content_length_precheck(tmp_path, mock_get):
    mock_get(lambda url: FakeResponse(headers={"Content-Length": "999999"}))
    with pytest.raises(RegistryError):
        common.download_artifact(artifact(), tmp_path, max_bytes=1_000)
    assert list(tmp_path.iterdir()) == []


def test_hash_mismatch_rejected_and_cleaned(tmp_path, mock_get):
    mock_get(lambda url: FakeResponse())
    art = artifact(sha256="0" * 64, metadata={"packagetype": "sdist"})
    with pytest.raises(RegistryError):
        common.download_artifact(art, tmp_path, max_bytes=10_000)
    assert art.hash_verified is False
    assert art.metadata["registry_digest_present"] is True
    assert art.metadata["registry_digest_verified"] is False
    assert list(tmp_path.iterdir()) == []


def test_missing_digest_never_verified(tmp_path, mock_get):
    """Local hash + packagetype metadata must NOT mark an artifact verified."""
    mock_get(lambda url: FakeResponse())
    art = artifact(metadata={"packagetype": "bdist_wheel"})
    result = common.download_artifact(art, tmp_path, max_bytes=10_000)
    assert result.sha256 == hashlib.sha256(BODY).hexdigest()  # local hash recorded
    assert result.hash_verified is False
    assert result.metadata["registry_digest_present"] is False
    assert result.metadata["registry_digest_verified"] is False


def test_matching_registry_digest_verified(tmp_path, mock_get):
    mock_get(lambda url: FakeResponse())
    digest = hashlib.sha256(BODY).hexdigest()
    art = artifact(sha256=digest, metadata={"packagetype": "sdist"})
    result = common.download_artifact(art, tmp_path, max_bytes=10_000)
    assert result.hash_verified is True
    assert result.metadata["registry_digest_present"] is True
    assert result.metadata["registry_digest_verified"] is True
    assert result.metadata["registry_sha256"] == digest


def test_get_json_rejects_private_and_http(mock_get):
    calls = mock_get(lambda url: FakeResponse(json_data={"ok": True}))
    for url in ("http://pypi.org/pypi/demo/json", "https://127.0.0.1/pypi/demo/json",
                "https://169.254.169.254/latest/meta-data/"):
        with pytest.raises(RegistryError):
            common.get_json(url)
    assert calls == []
    assert common.get_json("https://pypi.org/pypi/demo/json") == {"ok": True}
