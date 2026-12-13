"""Security tests for SSRF protection, DNS validation, redirects, size limits, and timeouts."""

from __future__ import annotations

import asyncio
from unittest.mock import patch

import httpx
import pytest

from app.core.exceptions import (
    RedirectLimitExceededError,
    ResponseSizeExceededError,
    SSRFBlockedError,
    UnsafeUrlError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
)
from app.security.ssrf_guard import (
    SafeHttpClient,
    _PinnedSSRFNetworkBackend,
    make_dns_resolver,
    validate_ip_address,
    validate_url_syntax,
)


def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


async def _async_public_dns(host: str, port: int) -> list[str]:
    return _public_dns(host, port)


class TestUrlSyntaxAndIpValidation:
    def test_accepts_valid_http_and_https(self) -> None:
        v_http = validate_url_syntax("http://example.com/path?x=1")
        v_https = validate_url_syntax("https://careers.example.org:8443/internships")
        assert v_http.scheme == "http"
        assert v_http.port == 80
        assert v_https.scheme == "https"
        assert v_https.port == 8443

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "example.com/no-scheme",
            "file:///etc/passwd",
            "ftp://files.example.com/a.zip",
            "gopher://127.0.0.1:6379/_INFO",
            "javascript:alert(1)",
            "data:text/html,<script>alert(1)</script>",
            "https://user:pass@example.com/login",
            "https://example.com/bad\nheader",
            "https://example.com/bad\\path",
            "https://2130706433/",
            "https://0x7f000001/",
            "https://" + ("a" * 2050) + ".com",
        ],
    )
    def test_rejects_invalid_or_unsafe_urls(self, bad_url: str) -> None:
        with pytest.raises((UnsafeUrlError, SSRFBlockedError)):
            validate_url_syntax(bad_url)

    @pytest.mark.parametrize(
        "localhost_url",
        [
            "http://localhost/admin",
            "https://api.localhost:8080/internal",
            "http://localhost.localdomain/status",
            "http://ip6-localhost/",
            "http://service.internal/health",
            "http://printer.local/config",
        ],
    )
    def test_blocks_localhost_hostnames(self, localhost_url: str) -> None:
        with pytest.raises(SSRFBlockedError):
            validate_url_syntax(localhost_url)

    @pytest.mark.parametrize(
        "blocked_ip",
        [
            "127.0.0.1",
            "127.255.0.1",
            "0.0.0.0",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.254",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.169.254",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd00:ec2::254",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.5",
        ],
    )
    def test_blocks_private_loopback_and_metadata_ips(self, blocked_ip: str) -> None:
        with pytest.raises(SSRFBlockedError):
            validate_ip_address(blocked_ip)

    @pytest.mark.parametrize(
        "metadata_url",
        [
            "http://169.254.169.254/latest/meta-data/",
            "http://metadata.google.internal/computeMetadata/v1/",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
            "http://[fd00:ec2::254]/latest/meta-data/",
        ],
    )
    def test_blocks_cloud_metadata_urls(self, metadata_url: str) -> None:
        with pytest.raises(SSRFBlockedError):
            validate_url_syntax(metadata_url)

    def test_blocks_dns_resolving_to_private_or_mixed_ips(self) -> None:
        async def mixed_dns(_host: str, _port: int) -> list[str]:
            return ["93.184.216.34", "10.0.0.12"]

        client = SafeHttpClient(dns_resolver=make_dns_resolver(mixed_dns))
        validated = validate_url_syntax("https://rebind.example.com/offer")
        with pytest.raises(SSRFBlockedError):
            asyncio.run(client.resolve_and_validate(validated))


class TestSafeHttpClientRedirectsSizeAndTimeouts:
    def test_blocks_redirect_to_private_or_metadata_ip_before_request(self) -> None:
        visited_urls: list[str] = []

        async def mock_dns(host: str, _port: int) -> list[str]:
            if host == "public.example":
                return ["93.184.216.34"]
            if host == "internal-alias.example":
                return ["169.254.169.254"]
            return ["93.184.216.34"]

        def handler(request: httpx.Request) -> httpx.Response:
            visited_urls.append(str(request.url))
            if request.url.host == "public.example":
                return httpx.Response(
                    302,
                    headers={"Location": "http://internal-alias.example/latest/meta-data/"},
                )
            return httpx.Response(200, text="should never execute")

        client = SafeHttpClient(
            dns_resolver=make_dns_resolver(mock_dns),
            transport=httpx.MockTransport(handler),
        )
        with pytest.raises(SSRFBlockedError):
            asyncio.run(client.fetch("https://public.example/start"))

        assert visited_urls == ["https://public.example/start"]

    def test_blocks_redirect_directly_to_localhost(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            return httpx.Response(301, headers={"Location": "http://127.0.0.1:8000/secret"})

        client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(handler),
        )
        with pytest.raises(SSRFBlockedError):
            asyncio.run(client.fetch("https://short.example/abc"))

    def test_enforces_maximum_5_redirects(self) -> None:
        def make_hop_handler(total_hops: int):
            def handler(request: httpx.Request) -> httpx.Response:
                hop_num = int(request.url.path.strip("/") or "0")
                if hop_num < total_hops:
                    return httpx.Response(302, headers={"Location": f"/{hop_num + 1}"})
                return httpx.Response(200, text="final ok")

            return handler

        # Exactly 5 redirects (6 requests total: /0 -> /1 -> /2 -> /3 -> /4 -> /5) succeeds
        ok_client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(make_hop_handler(5)),
            max_redirects=5,
        )
        result = asyncio.run(ok_client.fetch("https://redir.example/0"))
        assert result.status_code == 200
        assert len(result.redirect_chain) == 6

        # 6 redirects exceeds max_redirects=5
        bad_client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(make_hop_handler(6)),
            max_redirects=5,
        )
        with pytest.raises(RedirectLimitExceededError):
            asyncio.run(bad_client.fetch("https://redir.example/0"))

    def test_enforces_response_size_limit_header_and_streaming(self) -> None:
        def header_oversize(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Length": "70000"},
                content=b"x" * 100,
            )

        client1 = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(header_oversize),
            max_response_bytes=65_536,
        )
        with pytest.raises(ResponseSizeExceededError):
            asyncio.run(client1.fetch("https://files.example/large"))

        def stream_oversize(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"A" * 65_537)

        client2 = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(stream_oversize),
            max_response_bytes=65_536,
        )
        with pytest.raises(ResponseSizeExceededError):
            asyncio.run(client2.fetch("https://files.example/stream-large"))

        def stream_exact(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(200, content=b"B" * 65_536)

        client3 = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(stream_exact),
            max_response_bytes=65_536,
        )
        ok = asyncio.run(client3.fetch("https://files.example/exact"))
        assert len(ok.body_snippet) == 65_536

    def test_handles_timeouts_safely(self) -> None:
        def timeout_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("simulated timeout", request=request)

        client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(timeout_handler),
        )
        with pytest.raises(UpstreamTimeoutError):
            asyncio.run(client.fetch("https://slow.example/hang"))

    def test_pinned_network_backend_blocks_unix_sockets_and_rebinding_peer_ip(self) -> None:
        class _FakeSocket:
            def __init__(self, peer_ip: str) -> None:
                self._peer_ip = peer_ip

            def getpeername(self):
                return (self._peer_ip, 443)

        class _FakeStream:
            def __init__(self, peer_ip: str) -> None:
                self._sock = _FakeSocket(peer_ip)
                self.closed = False

            def get_extra_info(self, name: str):
                return self._sock if name == "socket" else None

            async def aclose(self) -> None:
                self.closed = True

        class _FakeInnerBackend:
            def __init__(self, peer_ip: str) -> None:
                self.last_connected_host: str | None = None
                self.stream = _FakeStream(peer_ip)

            async def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
                self.last_connected_host = host
                return self.stream

        # Verify Unix domain sockets are unconditionally blocked
        backend = _PinnedSSRFNetworkBackend(inner=_FakeInnerBackend("93.184.216.34"))  # type: ignore[arg-type]
        with pytest.raises(SSRFBlockedError):
            asyncio.run(backend.connect_unix_socket("/var/run/docker.sock"))

        # Verify peer IP re-check closes stream if connected peer turns out private
        evil_inner = _FakeInnerBackend("127.0.0.1")
        evil_backend = _PinnedSSRFNetworkBackend(inner=evil_inner)  # type: ignore[arg-type]
        with pytest.raises(SSRFBlockedError):
            asyncio.run(evil_backend.connect_tcp("93.184.216.34", 443))
        assert evil_inner.stream.closed is True

    def test_rejects_disallowed_binary_and_executable_content_types(self) -> None:
        def binary_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "application/octet-stream"},
                content=b"MZ\x90\x00",
            )

        client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(binary_handler),
        )
        with pytest.raises(UnsupportedContentTypeError):
            asyncio.run(client.fetch("https://downloads.example/payload.exe"))

        def html_handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/html; charset=utf-8"},
                content=b"<html><title>Careers</title></html>",
            )

        ok_client = SafeHttpClient(
            dns_resolver=make_dns_resolver(_async_public_dns),
            transport=httpx.MockTransport(html_handler),
        )
        res = asyncio.run(ok_client.fetch("https://careers.example/"))
        assert res.status_code == 200
