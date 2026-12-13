"""Centralized SSRF-hardened URL validation and outbound HTTP fetching boundary.

All outbound HTTP requests for redirect inspection or safe page-metadata checks
must pass through SafeHttpClient. No arbitrary/unsafe URL-fetching function is
exposed anywhere in the codebase.
"""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
import ipaddress
import re
import socket
import time
from typing import Any, Iterator, Protocol
from urllib.parse import urljoin, urlsplit

import httpcore
import httpx

from app.core.exceptions import (
    RedirectLimitExceededError,
    RedirectLoopError,
    ResponseSizeExceededError,
    SSRFBlockedError,
    UnsafeUrlError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
)

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address

_ALLOWED_SCHEMES = frozenset({"http", "https"})
_REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
_EXECUTABLE_MAGIC_PREFIXES: tuple[bytes, ...] = (
    b"MZ",
    b"\x7fELF",
    b"\xca\xfe\xba\xbe",
    b"\xcf\xfa\xed\xfe",
)
_DEFAULT_ALLOWED_CONTENT_TYPES = frozenset(
    {
        "text/html",
        "application/xhtml+xml",
        "text/plain",
        "application/json",
        "application/xml",
        "text/xml",
    }
)
_BLOCKED_HOSTNAMES = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
        "metadata",
        "metadata.google.internal",
        "metadata.goog",
    }
)

# Extra reserved/special-use networks blocked unconditionally
_BLOCKED_NETWORKS: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...] = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),  # CGNAT
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),  # Link-local & cloud metadata
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
    ipaddress.ip_network("fd00:ec2::254/128"),  # AWS IPv6 metadata
)

_AMBIGUOUS_IPV4_RE = re.compile(r"^(?:0x[0-9a-f]+|\d+)(?:\.(?:0x[0-9a-f]+|\d+)){0,3}$", re.I)
_CONTROL_OR_SPACE_RE = re.compile(r"[\x00-\x20\x7f\\]")

_pinned_ip_ctx: ContextVar[str | None] = ContextVar("inksentry_pinned_ip", default=None)


class DnsResolverPort(Protocol):
    """Protocol for resolving a hostname and port into IP address strings."""

    async def resolve(self, hostname: str, port: int) -> list[str]:
        """Return resolved IP address strings for the target hostname."""


class SystemDnsResolver:
    """Default async DNS resolver using the OS getaddrinfo lookup."""

    async def resolve(self, hostname: str, port: int) -> list[str]:
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(
                hostname,
                port,
                family=socket.AF_UNSPEC,
                type=socket.SOCK_STREAM,
            )
        except OSError as exc:
            raise UnsafeUrlError(f"DNS resolution failed for host '{hostname}'.") from exc

        ips: list[str] = []
        for info in infos:
            sockaddr = info[4]
            if sockaddr and isinstance(sockaddr[0], str):
                ip_str = sockaddr[0].split("%", 1)[0]
                if ip_str not in ips:
                    ips.append(ip_str)
        return ips


def validate_ip_address(ip_str: str) -> IPAddress:
    """Validate that an IP address is strictly global and non-internal.

    Rejects loopback, RFC 1918 private, CGNAT, link-local, cloud metadata,
    multicast, unspecified, reserved, and IPv4-mapped/tunnelled private IPv6.
    """
    cleaned = ip_str.strip().split("%", 1)[0]
    try:
        ip: IPAddress = ipaddress.ip_address(cleaned)
    except ValueError as exc:
        raise UnsafeUrlError(f"Invalid IP address '{ip_str}'.") from exc

    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            validate_ip_address(str(ip.ipv4_mapped))
            return ip
        if ip.sixtofour is not None:
            validate_ip_address(str(ip.sixtofour))
        if ip.teredo is not None:
            validate_ip_address(str(ip.teredo[0]))
            validate_ip_address(str(ip.teredo[1]))

    if (
        ip.is_private
        or ip.is_loopback
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
        or not ip.is_global
    ):
        raise SSRFBlockedError("Target IP address falls in a blocked non-global range.")

    for network in _BLOCKED_NETWORKS:
        if ip in network:
            raise SSRFBlockedError("Target IP address falls in a blocked network range.")

    return ip


@dataclass(frozen=True, slots=True)
class ValidatedUrl:
    """Normalized and SSRF-prechecked URL components."""

    url: str
    scheme: str
    ascii_host: str
    port: int
    is_ip_literal: bool


def validate_url_syntax(raw_url: str, *, max_length: int = 2048) -> ValidatedUrl:
    """Validate URL syntax, scheme allowlist, credentials, and obvious local hosts."""
    if not isinstance(raw_url, str):
        raise UnsafeUrlError("URL must be a string.")

    candidate = raw_url.strip()
    if not candidate:
        raise UnsafeUrlError("URL cannot be empty.")
    if len(candidate) > max_length:
        raise UnsafeUrlError(f"URL exceeds maximum length of {max_length} characters.")
    if _CONTROL_OR_SPACE_RE.search(candidate):
        raise UnsafeUrlError("URL contains disallowed whitespace, backslashes, or control characters.")

    try:
        parsed = urlsplit(candidate)
    except ValueError as exc:
        raise UnsafeUrlError("Malformed URL.") from exc

    scheme = parsed.scheme.lower()
    if scheme not in _ALLOWED_SCHEMES:
        raise UnsafeUrlError(
            f"Unsupported URL scheme '{scheme or 'none'}'. Only http and https are allowed."
        )

    if parsed.username is not None or parsed.password is not None:
        raise UnsafeUrlError("URLs containing embedded credentials are not allowed.")

    hostname = parsed.hostname
    if not hostname:
        raise UnsafeUrlError("URL must include a valid hostname.")

    host_lower = hostname.rstrip(".").lower()
    if not host_lower:
        raise UnsafeUrlError("URL hostname is empty.")

    if (
        host_lower in _BLOCKED_HOSTNAMES
        or host_lower.endswith(".localhost")
        or host_lower.endswith(".internal")
        or host_lower.endswith(".local")
    ):
        raise SSRFBlockedError("Access to localhost or internal metadata hostnames is blocked.")

    try:
        port = parsed.port
    except ValueError as exc:
        raise UnsafeUrlError("URL contains an invalid port number.") from exc

    effective_port = port if port is not None else (443 if scheme == "https" else 80)
    if effective_port < 1 or effective_port > 65535:
        raise UnsafeUrlError("Port out of valid 1-65535 range.")

    # Check whether hostname is a canonical IP literal first.
    is_ip_literal = False
    try:
        ipaddress.ip_address(host_lower)
        is_ip_literal = True
    except ValueError:
        is_ip_literal = False

    if is_ip_literal:
        validate_ip_address(host_lower)
        ascii_host = host_lower
    else:
        # Block non-canonical integer, hex, octal, or shorthand IPv4 encodings (e.g. 2130706433, 0x7f.1).
        if _AMBIGUOUS_IPV4_RE.match(host_lower):
            raise UnsafeUrlError("Ambiguous numeric IPv4 hostnames are not allowed.")
        try:
            ascii_host = host_lower.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise UnsafeUrlError("Invalid internationalized domain name.") from exc

        if not ascii_host or len(ascii_host) > 253:
            raise UnsafeUrlError("Hostname length is invalid.")

    return ValidatedUrl(
        url=candidate,
        scheme=scheme,
        ascii_host=ascii_host,
        port=effective_port,
        is_ip_literal=is_ip_literal,
    )


class _PinnedSSRFNetworkBackend(httpcore.AsyncNetworkBackend):
    """Network backend that connects directly to the DNS-pinned global IP.

    Prevents DNS rebinding (TOCTOU) between pre-flight DNS validation and
    socket connection, and re-verifies the connected peer socket IP.
    """

    def __init__(self, inner: httpcore.AsyncNetworkBackend | None = None) -> None:
        self._inner = inner or httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        pinned_ip = _pinned_ip_ctx.get()
        target_host = pinned_ip if pinned_ip is not None else host
        validate_ip_address(target_host)

        stream = await self._inner.connect_tcp(
            target_host,
            port,
            timeout=timeout,
            local_address=local_address,
            socket_options=socket_options,
        )

        # Defense-in-depth: re-verify the live connected peer IP.
        sock = stream.get_extra_info("socket")
        if sock is not None:
            try:
                peer = sock.getpeername()
                if peer and isinstance(peer[0], str):
                    validate_ip_address(peer[0])
            except SSRFBlockedError:
                await stream.aclose()
                raise
            except OSError:
                pass
        return stream

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any = None,
    ) -> httpcore.AsyncNetworkStream:
        raise SSRFBlockedError("Unix domain socket connections are strictly prohibited.")

    async def sleep(self, seconds: float) -> None:
        await self._inner.sleep(seconds)


_HTTPCORE_EXCEPTION_MAP: dict[type[Exception], type[httpx.HTTPError]] = {
    httpcore.TimeoutException: httpx.TimeoutException,
    httpcore.ConnectTimeout: httpx.ConnectTimeout,
    httpcore.ReadTimeout: httpx.ReadTimeout,
    httpcore.WriteTimeout: httpx.WriteTimeout,
    httpcore.PoolTimeout: httpx.PoolTimeout,
    httpcore.NetworkError: httpx.NetworkError,
    httpcore.ConnectError: httpx.ConnectError,
    httpcore.ReadError: httpx.ReadError,
    httpcore.WriteError: httpx.WriteError,
    httpcore.ProxyError: httpx.ProxyError,
    httpcore.UnsupportedProtocol: httpx.UnsupportedProtocol,
    httpcore.ProtocolError: httpx.ProtocolError,
    httpcore.LocalProtocolError: httpx.LocalProtocolError,
    httpcore.RemoteProtocolError: httpx.RemoteProtocolError,
}


@contextmanager
def _map_httpcore_exceptions() -> Iterator[None]:
    """Translate low-level httpcore transport errors into public httpx.HTTPError types."""
    try:
        yield
    except Exception as exc:
        mapped_exc: type[httpx.HTTPError] | None = None
        for from_exc, to_exc in _HTTPCORE_EXCEPTION_MAP.items():
            if not isinstance(exc, from_exc):
                continue
            if mapped_exc is None or issubclass(to_exc, mapped_exc):
                mapped_exc = to_exc
        if mapped_exc is None:
            raise
        raise mapped_exc(str(exc)) from exc


class _PinnedResponseByteStream(httpx.AsyncByteStream):
    """Adapts an httpcore response stream to HTTPX's AsyncByteStream contract."""

    def __init__(self, core_stream: AsyncIterable[bytes]) -> None:
        self._core_stream = core_stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        with _map_httpcore_exceptions():
            async for chunk in self._core_stream:
                yield chunk

    async def aclose(self) -> None:
        close_fn = getattr(self._core_stream, "aclose", None)
        if callable(close_fn):
            await close_fn()


class _PinnedSSRFTransport(httpx.AsyncBaseTransport):
    """httpx transport wrapping httpcore.AsyncConnectionPool with IP pinning."""

    def __init__(self, pool: httpcore.AsyncConnectionPool | None = None) -> None:
        self._pool = pool or httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True, trust_env=False),
            network_backend=_PinnedSSRFNetworkBackend(),
            max_keepalive_connections=0,
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        core_request = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,
            extensions=request.extensions,
        )
        with _map_httpcore_exceptions():
            core_response = await self._pool.handle_async_request(core_request)

        return httpx.Response(
            status_code=core_response.status,
            headers=core_response.headers,
            stream=_PinnedResponseByteStream(core_response.stream),
            extensions=core_response.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


@dataclass(frozen=True, slots=True)
class SafeFetchResult:
    """Result of an SSRF-guarded HTTP inspection."""

    initial_url: str
    final_url: str
    status_code: int
    redirect_chain: list[str] = field(default_factory=list)
    headers: dict[str, str] = field(default_factory=dict)
    body_snippet: bytes = b""
    truncated: bool = False


class SafeHttpClient:
    """Centralized SSRF-hardened HTTP client for redirect & metadata inspection."""

    def __init__(
        self,
        *,
        dns_resolver: DnsResolverPort | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        max_redirects: int = 5,
        connect_timeout_seconds: float = 3.0,
        read_timeout_seconds: float = 4.0,
        total_timeout_seconds: float = 12.0,
        max_response_bytes: int = 65_536,
        allowed_content_types: frozenset[str] | None = _DEFAULT_ALLOWED_CONTENT_TYPES,
    ) -> None:
        self._dns_resolver: DnsResolverPort = dns_resolver or SystemDnsResolver()
        self._custom_transport = transport
        self._max_redirects = max_redirects
        self._connect_timeout = connect_timeout_seconds
        self._read_timeout = read_timeout_seconds
        self._total_timeout = total_timeout_seconds
        self._max_response_bytes = max_response_bytes
        self._allowed_content_types = allowed_content_types

    async def resolve_and_validate(self, validated: ValidatedUrl) -> str:
        """Resolve DNS for the validated URL, reject if any IP is unsafe, return pinned IP."""
        if validated.is_ip_literal:
            validate_ip_address(validated.ascii_host)
            return validated.ascii_host

        resolved_ips = await self._dns_resolver.resolve(validated.ascii_host, validated.port)
        if not resolved_ips:
            raise UnsafeUrlError(f"Host '{validated.ascii_host}' did not resolve to any IP address.")

        validated_ips = [validate_ip_address(ip_str) for ip_str in resolved_ips]
        return str(validated_ips[0])

    async def fetch(self, url: str, *, method: str = "GET") -> SafeFetchResult:
        """Fetch a URL safely, validating DNS, pinned IPs, redirects, timeouts, and size."""
        method_upper = method.upper()
        if method_upper not in {"HEAD", "GET"}:
            raise ValueError("SafeHttpClient only permits HEAD or GET requests.")

        deadline = time.monotonic() + self._total_timeout
        current_url = url
        redirect_chain: list[str] = []
        visited_targets: set[tuple[str, str, int, str, str]] = set()

        transport = self._custom_transport or _PinnedSSRFTransport()
        owns_transport = self._custom_transport is None

        try:
            timeout = httpx.Timeout(
                connect=self._connect_timeout,
                read=self._read_timeout,
                write=self._connect_timeout,
                pool=self._connect_timeout,
            )
            async with httpx.AsyncClient(
                transport=transport,
                follow_redirects=False,
                timeout=timeout,
                trust_env=False,
            ) as client:
                for hop in range(self._max_redirects + 1):
                    remaining = deadline - time.monotonic()
                    if remaining <= 0:
                        raise UpstreamTimeoutError("Total redirect inspection timeout exceeded.")

                    validated = validate_url_syntax(current_url)
                    parsed_hop = urlsplit(validated.url)
                    hop_key = (
                        validated.scheme,
                        validated.ascii_host,
                        validated.port,
                        parsed_hop.path,
                        parsed_hop.query,
                    )
                    if validated.url in redirect_chain or hop_key in visited_targets:
                        raise RedirectLoopError(
                            f"Redirect loop detected at '{validated.ascii_host}'."
                        )
                    visited_targets.add(hop_key)
                    pinned_ip = await self.resolve_and_validate(validated)
                    redirect_chain.append(validated.url)

                    token = _pinned_ip_ctx.set(pinned_ip)
                    try:
                        response = await asyncio.wait_for(
                            self._send_single_hop(client, method_upper, validated.url),
                            timeout=remaining,
                        )
                    except (httpx.TimeoutException, asyncio.TimeoutError) as exc:
                        raise UpstreamTimeoutError("Remote host connection or read timed out.") from exc
                    except httpx.HTTPError as exc:
                        raise UnsafeUrlError(f"Safe HTTP request failed: {type(exc).__name__}") from exc
                    finally:
                        _pinned_ip_ctx.reset(token)

                    if response.status_code in _REDIRECT_STATUS_CODES:
                        location = response.headers.get("location")
                        if not location:
                            return SafeFetchResult(
                                initial_url=url,
                                final_url=validated.url,
                                status_code=response.status_code,
                                redirect_chain=redirect_chain,
                                headers=dict(response.headers),
                            )
                        if hop >= self._max_redirects:
                            raise RedirectLimitExceededError(
                                f"Redirect chain exceeded maximum of {self._max_redirects} hops."
                            )
                        current_url = urljoin(validated.url, location.strip())
                        continue

                    return SafeFetchResult(
                        initial_url=url,
                        final_url=validated.url,
                        status_code=response.status_code,
                        redirect_chain=redirect_chain,
                        headers=dict(response.headers),
                        body_snippet=response.body_snippet,
                        truncated=response.truncated,
                    )

                raise RedirectLimitExceededError(
                    f"Redirect chain exceeded maximum of {self._max_redirects} hops."
                )
        finally:
            if owns_transport:
                await transport.aclose()

    async def _send_single_hop(
        self,
        client: httpx.AsyncClient,
        method: str,
        url: str,
    ) -> _HopResponse:
        async with client.stream(
            method,
            url,
            headers={"User-Agent": "inkSentry-SafetyInspector/1.0"},
        ) as resp:
            if resp.status_code in _REDIRECT_STATUS_CODES:
                return _HopResponse(
                    status_code=resp.status_code,
                    headers=dict(resp.headers),
                    body_snippet=b"",
                    truncated=False,
                )

            if method != "HEAD" and self._allowed_content_types is not None:
                raw_ct = resp.headers.get("content-type")
                if raw_ct is not None:
                    media_type = raw_ct.split(";", 1)[0].strip().lower()
                    if media_type and media_type not in self._allowed_content_types:
                        raise UnsupportedContentTypeError(
                            f"Content-Type '{media_type}' is not permitted for inspection."
                        )

            content_length = resp.headers.get("content-length")
            if content_length is not None:
                try:
                    declared_size = int(content_length)
                except ValueError:
                    declared_size = 0
                if declared_size > self._max_response_bytes:
                    raise ResponseSizeExceededError(
                        f"Remote response Content-Length exceeds {self._max_response_bytes} bytes."
                    )

            chunks: list[bytes] = []
            total_read = 0
            async for chunk in resp.aiter_bytes(chunk_size=8192):
                if total_read == 0 and chunk:
                    if any(chunk.startswith(magic) for magic in _EXECUTABLE_MAGIC_PREFIXES):
                        raise UnsupportedContentTypeError(
                            "Executable binary payload signature detected and blocked."
                        )
                total_read += len(chunk)
                if total_read > self._max_response_bytes:
                    raise ResponseSizeExceededError(
                        f"Remote response body exceeded {self._max_response_bytes} bytes."
                    )
                chunks.append(chunk)

            return _HopResponse(
                status_code=resp.status_code,
                headers=dict(resp.headers),
                body_snippet=b"".join(chunks),
                truncated=False,
            )


@dataclass(frozen=True, slots=True)
class _HopResponse:
    status_code: int
    headers: dict[str, str]
    body_snippet: bytes
    truncated: bool


async def verify_safe_url_only(
    url: str,
    *,
    dns_resolver: DnsResolverPort | None = None,
) -> tuple[ValidatedUrl, str]:
    """Validate URL syntax and resolve/verify global IP without issuing HTTP I/O."""
    validated = validate_url_syntax(url)
    client = SafeHttpClient(dns_resolver=dns_resolver)
    pinned_ip = await client.resolve_and_validate(validated)
    return validated, pinned_ip


def make_dns_resolver(lookup_fn: Callable[[str, int], Awaitable[list[str]]]) -> DnsResolverPort:
    """Helper adapting an async lookup function to DnsResolverPort for testing."""

    class _FnResolver:
        async def resolve(self, hostname: str, port: int) -> list[str]:
            return await lookup_fn(hostname, port)

    return _FnResolver()
