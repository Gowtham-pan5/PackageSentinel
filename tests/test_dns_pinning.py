"""DNS-rebinding defense: fake resolver + fake socket/TLS, no real network."""
from __future__ import annotations

import io

import pytest
import requests

from packagesentinel.registry import common, pinned
from packagesentinel.registry.base import RegistryError
from packagesentinel.registry.pinned import PinnedHTTPSAdapter

PUBLIC_V4 = "93.184.216.34"
PUBLIC_V6 = "2606:2800:220:1:248:1893:25c8:1946"


def http_bytes(status=200, body=b"hello", headers=None):
    lines = [f"HTTP/1.1 {status} X", f"Content-Length: {len(body)}"]
    for k, v in (headers or {}).items():
        lines.append(f"{k}: {v}")
    return ("\r\n".join(lines) + "\r\n\r\n").encode() + body


class FakeSocket:
    def __init__(self, response: bytes):
        self._buf = io.BytesIO(response)
        self.sent = b""
        self.closed = False
        self.timeout = None

    def sendall(self, data):
        self.sent += data

    def makefile(self, mode):
        return self._buf

    def settimeout(self, value):
        self.timeout = value

    def close(self):
        self.closed = True


def make_session(resolver, connector):
    session = requests.Session()
    session.trust_env = False
    session.mount("https://", PinnedHTTPSAdapter(resolver=resolver, connector=connector))
    return session


def recording_connector(response=http_bytes()):
    calls = []
    sockets = []

    def connector(ip, port, host, timeout):
        calls.append((ip, port, host, timeout))
        sock = FakeSocket(response)
        sockets.append(sock)
        return sock

    return connector, calls, sockets


def test_valid_public_ip_proceeds_and_sni_host_preserved():
    connector, calls, sockets = recording_connector()
    session = make_session(lambda host, port: [PUBLIC_V4], connector)
    resp = session.get("https://files.pythonhosted.org/packages/demo.tar.gz", timeout=10)
    assert resp.status_code == 200
    assert resp.content == b"hello"
    # Connected to the validated IP, TLS hostname = original host.
    assert calls == [(PUBLIC_V4, 443, "files.pythonhosted.org", 10)]
    assert b"Host: files.pythonhosted.org\r\n" in sockets[0].sent
    assert b"GET /packages/demo.tar.gz HTTP/1.1" in sockets[0].sent


def test_any_private_answer_rejected_before_connecting():
    connector, calls, _ = recording_connector()
    session = make_session(lambda host, port: [PUBLIC_V4, "169.254.169.254"], connector)
    with pytest.raises(RegistryError):
        session.get("https://pypi.org/pypi/demo/json")
    assert calls == []  # complete answer validated before any connection


@pytest.mark.parametrize("bad_ip", ["127.0.0.1", "10.0.0.5", "192.168.1.1",
                                    "169.254.169.254", "0.0.0.0", "224.0.0.1",
                                    "::1", "fe80::1", "fd00::1"])
def test_non_public_resolved_ips_rejected(bad_ip):
    connector, calls, _ = recording_connector()
    session = make_session(lambda host, port: [bad_ip], connector)
    with pytest.raises(RegistryError):
        session.get("https://registry.npmjs.org/demo")
    assert calls == []


def test_ipv6_public_ok_private_rejected():
    connector, calls, _ = recording_connector()
    session = make_session(lambda host, port: [PUBLIC_V6], connector)
    assert session.get("https://pypi.org/x").status_code == 200
    assert calls[0][0] == PUBLIC_V6


def test_dns_rebinding_second_resolution_rejected():
    """First answer public (allowed), rebound answer private (refused)."""
    answers = iter([[PUBLIC_V4], ["127.0.0.1"]])
    connector, calls, _ = recording_connector()
    session = make_session(lambda host, port: next(answers), connector)
    assert session.get("https://pypi.org/pypi/demo/json").status_code == 200
    with pytest.raises(RegistryError):
        session.get("https://pypi.org/pypi/demo/json")
    assert len(calls) == 1  # private rebound address never connected to


def test_redirect_repins_and_revalidates(monkeypatch):
    """Redirect hop: new host re-resolved; private answer refused."""
    responses = {
        "pypi.org": http_bytes(302, b"", {"Location": "https://files.pythonhosted.org/x.tgz"}),
    }
    resolutions = {"pypi.org": [PUBLIC_V4], "files.pythonhosted.org": ["10.1.2.3"]}
    connector, calls, _ = recording_connector()
    # Serve the redirect for the first (only) connection.
    connector2_calls = calls

    def connector_fn(ip, port, host, timeout):
        connector2_calls.append((ip, port, host, timeout))
        return FakeSocket(responses[host])

    session = make_session(lambda host, port: resolutions[host], connector_fn)
    monkeypatch.setattr(common, "SESSION", session)
    with pytest.raises(RegistryError):
        common._get_validated("https://pypi.org/packages/x.tgz", artifact=True, stream=True)
    assert [c[2] for c in calls] == ["pypi.org"]  # redirect target never connected


def test_redirect_to_public_host_followed(monkeypatch):
    bodies = {
        "pypi.org": http_bytes(302, b"", {"Location": "https://files.pythonhosted.org/x.tgz"}),
        "files.pythonhosted.org": http_bytes(200, b"artifact"),
    }

    def connector(ip, port, host, timeout):
        return FakeSocket(bodies[host])

    session = make_session(lambda host, port: [PUBLIC_V4], connector)
    monkeypatch.setattr(common, "SESSION", session)
    with common._get_validated("https://pypi.org/packages/x.tgz",
                               artifact=True, stream=True) as resp:
        assert resp.status_code == 200
        assert b"".join(resp.iter_content(4)) == b"artifact"


def test_default_connector_uses_sni_and_verifying_context(monkeypatch):
    seen = {}

    class FakeRaw:
        def close(self):
            seen["raw_closed"] = True

    class FakeContext:
        def wrap_socket(self, sock, server_hostname=None):
            seen["server_hostname"] = server_hostname
            seen["wrapped"] = sock
            return "tls-socket"

    monkeypatch.setattr(pinned.socket, "create_connection",
                        lambda addr, timeout=None: seen.update(addr=addr) or FakeRaw())
    monkeypatch.setattr(pinned.ssl, "create_default_context",
                        lambda **kw: seen.update(ctx_kwargs=kw) or FakeContext())
    result = pinned.default_connector(PUBLIC_V4, 443, "pypi.org", 5)
    assert result == "tls-socket"
    assert seen["addr"] == (PUBLIC_V4, 443)          # TCP to pinned IP
    assert seen["server_hostname"] == "pypi.org"     # SNI/cert check on hostname
    assert seen["ctx_kwargs"] == {}                  # default verifying context


def test_streaming_and_chunked_body():
    chunked = (b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n"
               b"5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n")
    connector, _, _ = recording_connector(chunked)
    session = make_session(lambda host, port: [PUBLIC_V4], connector)
    resp = session.get("https://files.pythonhosted.org/x.tgz", stream=True)
    assert b"".join(resp.iter_content(3)) == b"hello world"


def test_proxy_and_tls_disable_refused():
    connector, calls, _ = recording_connector()
    adapter = PinnedHTTPSAdapter(resolver=lambda h, p: [PUBLIC_V4], connector=connector)
    session = requests.Session()
    session.trust_env = False
    session.mount("https://", adapter)
    with pytest.raises(RegistryError):
        session.get("https://pypi.org/x", proxies={"https": "http://127.0.0.1:8080"})
    with pytest.raises(RegistryError):
        session.get("https://pypi.org/x", verify=False)
    assert calls == []


def test_opt_out_env_delegates_to_standard_transport(monkeypatch):
    monkeypatch.setenv(pinned.DISABLE_ENV, "1")
    connector, calls, _ = recording_connector()
    adapter = PinnedHTTPSAdapter(resolver=lambda h, p: [PUBLIC_V4], connector=connector)
    delegated = {}

    def fake_super_send(self, request, **kwargs):
        delegated["url"] = request.url
        resp = requests.Response()
        resp.status_code = 200
        resp._content = b"standard"
        resp.url = request.url
        return resp

    monkeypatch.setattr(pinned.HTTPAdapter, "send", fake_super_send)
    session = requests.Session()
    session.trust_env = False
    session.mount("https://", adapter)
    assert session.get("https://pypi.org/x").content == b"standard"
    assert calls == []  # pinned connector not used when opted out


def test_common_session_has_pinned_adapter_by_default():
    adapter = common.SESSION.get_adapter("https://pypi.org/pypi/demo/json")
    assert isinstance(adapter, PinnedHTTPSAdapter)


def test_empty_dns_answer_rejected():
    connector, calls, _ = recording_connector()
    session = make_session(lambda host, port: [], connector)
    with pytest.raises(RegistryError):
        session.get("https://pypi.org/x")
    assert calls == []
