"""DNS-rebinding-resistant HTTPS transport for registry requests.

Threat: ``validate_url`` checks the hostname string, but a normal HTTP
client then re-resolves that hostname itself. If DNS answers change
between validation and connection (rebinding / hostile resolver /
compromised DNS for an allowlisted name), the client could connect to a
loopback/private/metadata address even though the URL looked safe.

Defense implemented here (resolve-validate-pin):

1. Resolve the hostname ourselves (``socket.getaddrinfo``).
2. Validate EVERY returned address: each must be a global/public IP.
   If any answer is private/loopback/link-local/reserved/multicast or a
   metadata address, the whole request is refused -- an attacker must not
   be able to hide a private address behind a public one and hope the
   client picks it.
3. Connect to a validated IP literal directly (no second resolution, so
   no TOCTOU window), while TLS SNI and certificate hostname verification
   still use the original hostname (``server_hostname=host`` with a
   default verifying context). TLS verification is never disabled.
4. Redirects are handled by the caller (``common._get_validated``) one hop
   at a time; each hop is a fresh request through this adapter, so every
   redirect target is re-validated (URL guard) and re-pinned (here).

Coverage honesty: this adapter is mounted on ``common.SESSION``, so it
covers the requests-based paths in ``common.py`` (``get_json`` and
artifact download). It does NOT cover the httpx-based dependency
resolver, the advisory fetcher's own ``requests.Session``, or the
pip/npm subprocess download paths -- those still rely on the URL
allowlist (and, for pip/npm, registry pinning) and retain a DNS-rebinding
TOCTOU gap. Proxies are refused in pinned mode: a proxy would resolve
the hostname itself, defeating pinning. Set
``PACKAGESENTINEL_DISABLE_DNS_PINNING=1`` only for local development
behind a proxy/mirror; that re-opens the rebinding gap.
"""
from __future__ import annotations

import http.client
import ipaddress
import os
import socket
import ssl
from typing import Callable, Iterable, Optional
from urllib.parse import urlparse

import requests
from requests.adapters import HTTPAdapter
from requests.structures import CaseInsensitiveDict

from .base import RegistryError

DISABLE_ENV = "PACKAGESENTINEL_DISABLE_DNS_PINNING"

# resolver(host, port) -> iterable of IP-literal strings
Resolver = Callable[[str, int], Iterable[str]]
# connector(ip, port, host, timeout) -> connected, TLS-wrapped socket-like
Connector = Callable[[str, int, str, Optional[float]], object]


def dns_pinning_disabled() -> bool:
    return os.environ.get(DISABLE_ENV, "").strip().lower() in ("1", "true", "yes")


def default_resolver(host: str, port: int) -> list[str]:
    """Resolve via getaddrinfo, returning deduplicated IP literals."""
    infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
    ips: list[str] = []
    for info in infos:
        ip = info[4][0]
        if ip not in ips:
            ips.append(ip)
    return ips


def validate_resolved_ips(host: str, ips: Iterable[str]) -> list[str]:
    """Every resolved address must be global; any bad answer refuses all."""
    resolved = list(ips)
    if not resolved:
        raise RegistryError(f"DNS resolution returned no addresses for {host}")
    for raw in resolved:
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            raise RegistryError(f"DNS for {host} returned a non-IP answer: {raw!r}") from None
        # is_global is False for loopback, RFC1918, link-local (incl.
        # 169.254.169.254), reserved, unspecified and CGNAT; multicast
        # reports is_global=True in ipaddress, so reject it explicitly.
        if not ip.is_global or ip.is_multicast or ip.is_reserved or ip.is_unspecified:
            raise RegistryError(
                f"Refusing connection to {host}: DNS resolved to non-public address {raw}")
    return resolved


def resolve_and_validate(host: str, port: int, resolver: Resolver = default_resolver) -> list[str]:
    try:
        ips = resolver(host, port)
    except RegistryError:
        raise
    except OSError as exc:
        raise requests.ConnectionError(f"DNS resolution failed for {host}: {exc}") from exc
    return validate_resolved_ips(host, ips)


def default_connector(ip: str, port: int, host: str, timeout: Optional[float],
                      *, context: Optional[ssl.SSLContext] = None):
    """Connect to the validated IP; verify TLS against the hostname."""
    raw = socket.create_connection((ip, port), timeout=timeout)
    try:
        ctx = context or ssl.create_default_context()
        # SNI + certificate hostname check use the original hostname,
        # even though the TCP connection goes to the pinned IP literal.
        return ctx.wrap_socket(raw, server_hostname=host)
    except Exception:
        raw.close()
        raise


class _PinnedRaw:
    """Minimal raw-stream shim so requests can stream the body.

    http.client already de-chunks; we request ``Accept-Encoding: identity``
    so no content decoding is needed.
    """

    def __init__(self, response: http.client.HTTPResponse, sock) -> None:
        self._response = response
        self._sock = sock

    def read(self, amt: Optional[int] = None, decode_content: bool = True) -> bytes:
        if amt is None:
            return self._response.read()
        return self._response.read(amt)

    def stream(self, chunk_size: int = 8192, decode_content: bool = True):
        while True:
            chunk = self._response.read(chunk_size)
            if not chunk:
                break
            yield chunk

    def close(self) -> None:
        try:
            self._response.close()
        finally:
            self._sock.close()

    def release_conn(self) -> None:
        self.close()


class PinnedHTTPSAdapter(HTTPAdapter):
    """requests adapter that pins connections to validated IPs.

    Mount on a Session for ``https://``. Resolver/connector are injectable
    for tests; production defaults do real DNS + TLS.
    """

    def __init__(self, resolver: Optional[Resolver] = None,
                 connector: Optional[Connector] = None, **kwargs) -> None:
        super().__init__(**kwargs)
        self._resolver = resolver or default_resolver
        self._connector = connector  # None -> default_connector (needs context)

    def send(self, request, stream=False, timeout=None, verify=True, cert=None, proxies=None):
        if dns_pinning_disabled():
            # Explicit local-dev opt-out; re-opens the rebinding gap.
            return super().send(request, stream=stream, timeout=timeout,
                                verify=verify, cert=cert, proxies=proxies)
        if proxies and any(proxies.values()):
            raise RegistryError(
                "Refusing proxied registry request in DNS-pinned mode "
                f"(set {DISABLE_ENV}=1 only for local development)")
        if verify is False:
            raise RegistryError("Refusing registry request with TLS verification disabled")
        if cert:
            raise RegistryError("Client certificates are not supported by the pinned transport")

        parsed = urlparse(request.url)
        if parsed.scheme != "https" or not parsed.hostname:
            raise RegistryError(f"Pinned transport only handles HTTPS URLs: {request.url!r}")
        host = parsed.hostname
        port = parsed.port or 443

        connect_timeout, read_timeout = self._split_timeout(timeout)
        # Validate the COMPLETE DNS answer before connecting anywhere.
        ips = resolve_and_validate(host, port, self._resolver)

        context = None
        if isinstance(verify, str):  # CA bundle path
            context = ssl.create_default_context(cafile=verify)

        last_exc: Optional[Exception] = None
        sock = None
        for ip in ips:
            try:
                if self._connector is not None:
                    sock = self._connector(ip, port, host, connect_timeout)
                else:
                    sock = default_connector(ip, port, host, connect_timeout, context=context)
                break
            except (OSError, ssl.SSLError) as exc:
                last_exc = exc
                sock = None
        if sock is None:
            if isinstance(last_exc, (TimeoutError, socket.timeout)):
                raise requests.ConnectTimeout(
                    f"Connection to {host} timed out") from last_exc
            raise requests.ConnectionError(
                f"Connection to {host} failed: {last_exc}") from last_exc

        try:
            if read_timeout is not None and hasattr(sock, "settimeout"):
                sock.settimeout(read_timeout)
            sock.sendall(self._build_request(request, parsed, host, port))
            http_response = http.client.HTTPResponse(sock)
            http_response.begin()
        except (TimeoutError, socket.timeout) as exc:
            sock.close()
            raise requests.ReadTimeout(f"Reading from {host} timed out") from exc
        except (OSError, http.client.HTTPException) as exc:
            sock.close()
            raise requests.ConnectionError(f"Request to {host} failed: {exc}") from exc

        response = requests.Response()
        response.status_code = http_response.status
        response.headers = CaseInsensitiveDict(http_response.getheaders())
        response.url = request.url
        response.request = request
        response.raw = _PinnedRaw(http_response, sock)
        response.encoding = requests.utils.get_encoding_from_headers(response.headers)
        if not stream:
            # Match requests behaviour: body is read eagerly when not streaming.
            try:
                response.content
            finally:
                response.close()
        return response

    @staticmethod
    def _split_timeout(timeout) -> tuple[Optional[float], Optional[float]]:
        if isinstance(timeout, tuple):
            connect = timeout[0] if len(timeout) > 0 else None
            read = timeout[1] if len(timeout) > 1 else connect
            return connect, read
        return timeout, timeout

    @staticmethod
    def _build_request(request, parsed, host: str, port: int) -> bytes:
        target = parsed.path or "/"
        if parsed.query:
            target += "?" + parsed.query
        body = request.body
        if isinstance(body, str):
            body = body.encode("utf-8")
        lines = [f"{request.method} {target} HTTP/1.1"]
        host_header = host if port == 443 else f"{host}:{port}"
        if ":" in host and not host.startswith("["):  # IPv6 literal
            host_header = f"[{host}]" if port == 443 else f"[{host}]:{port}"
        lines.append(f"Host: {host_header}")
        for name, value in (request.headers or {}).items():
            if name.lower() in ("host", "accept-encoding", "connection", "content-length"):
                continue
            lines.append(f"{name}: {value}")
        lines.append("Accept-Encoding: identity")
        if body:
            lines.append(f"Content-Length: {len(body)}")
        lines.append("Connection: close")
        head = ("\r\n".join(lines) + "\r\n\r\n").encode("utf-8", "surrogateescape")
        return head + (body or b"")
