"""Regression tests for _PinnedSSRFTransport HTTPX AsyncByteStream compatibility and RDAP resilience."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import httpcore
import httpx
import pytest
from fastapi.testclient import TestClient

from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.core.config import Settings
from app.core.exceptions import (
    SSRFBlockedError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
)
from app.dependencies import get_url_scan_pipeline
from app.main import create_app
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, RiskStatus
from app.security.ssrf_guard import (
    SafeHttpClient,
    _PinnedResponseByteStream,
    _PinnedSSRFTransport,
    make_dns_resolver,
)
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository


class _RawHttpCoreStream:
    """Mimics httpcore's AsyncIterable response stream (NOT an httpx.AsyncByteStream)."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks
        self.closed = False

    async def __aiter__(self):
        for chunk in self._chunks:
            yield chunk

    async def aclose(self) -> None:
        self.closed = True


class _FakeHttpCorePool:
    """Fake httpcore.AsyncConnectionPool exercising _PinnedSSRFTransport end-to-end."""

    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.streams: list[_RawHttpCoreStream] = []
        self.pool_closed = False

    async def handle_async_request(self, request: httpcore.Request) -> httpcore.Response:
        result = self._handler(request)
        if isinstance(result, Exception):
            raise result
        status, headers, chunks = result
        raw_stream = _RawHttpCoreStream(chunks)
        self.streams.append(raw_stream)
        return httpcore.Response(
            status=status,
            headers=headers,
            content=raw_stream,
        )

    async def aclose(self) -> None:
        self.pool_closed = True


class _StaticDnsAdapter:
    def __init__(self, snapshot: DnsRecordsSnapshot) -> None:
        self._snapshot = snapshot

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        return self._snapshot


async def _public_ip_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_pinned_ssrf_transport_returns_httpx_async_byte_stream_and_cleans_up() -> None:
    pool = _FakeHttpCorePool(
        lambda _req: (
            200,
            [(b"content-type", b"application/rdap+json")],
            [b'{"events":', b"[]}"],
        )
    )
    transport = _PinnedSSRFTransport(pool=pool)  # type: ignore[arg-type]

    async def _direct_transport_check() -> None:
        req = httpx.Request("GET", "https://rdap.org/domain/example.com")
        resp = await transport.handle_async_request(req)
        assert isinstance(resp.stream, httpx.AsyncByteStream)
        assert isinstance(resp.stream, _PinnedResponseByteStream)
        body = await resp.aread()
        assert body == b'{"events":[]}'
        await resp.aclose()
        assert pool.streams[0].closed is True

    asyncio.run(_direct_transport_check())


def test_safe_http_client_normal_get_and_stream_cleanup_across_pinned_transport() -> None:
    pool = _FakeHttpCorePool(
        lambda _req: (
            200,
            [(b"content-type", b"application/json")],
            [b'{"ok":true}'],
        )
    )
    transport = _PinnedSSRFTransport(pool=pool)  # type: ignore[arg-type]
    client = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_ip_dns),
        transport=transport,
    )

    result = asyncio.run(client.fetch("https://rdap.org/domain/example.com", method="GET"))
    assert result.status_code == 200
    assert result.body_snippet == b'{"ok":true}'
    assert len(pool.streams) == 1
    assert pool.streams[0].closed is True

    # Verify early-abort cleanup when MIME type is disallowed
    bad_pool = _FakeHttpCorePool(
        lambda _req: (
            200,
            [(b"content-type", b"application/octet-stream")],
            [b"MZ"],
        )
    )
    bad_client = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_ip_dns),
        transport=_PinnedSSRFTransport(pool=bad_pool),  # type: ignore[arg-type]
    )
    with pytest.raises(UnsupportedContentTypeError):
        asyncio.run(bad_client.fetch("https://downloads.example/app.exe", method="GET"))
    assert len(bad_pool.streams) == 1
    assert bad_pool.streams[0].closed is True


def test_pinned_ssrf_transport_preserves_ssrf_and_redirect_validation() -> None:
    def redirect_handler(request: httpcore.Request) -> tuple[int, list[tuple[bytes, bytes]], list[bytes]]:
        target = request.url.target.decode("ascii")
        if target == "/start":
            return (
                302,
                [(b"location", b"https://careers.example/final")],
                [b""],
            )
        if target == "/to-private":
            return (
                302,
                [(b"location", b"http://169.254.169.254/latest/meta-data/")],
                [b""],
            )
        return (
            200,
            [(b"content-type", b"text/html")],
            [b"<html>ok</html>"],
        )

    pool = _FakeHttpCorePool(redirect_handler)
    client = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_ip_dns),
        transport=_PinnedSSRFTransport(pool=pool),  # type: ignore[arg-type]
    )

    # Valid multi-hop redirect closes every stream hop
    ok = asyncio.run(client.fetch("https://careers.example/start", method="GET"))
    assert ok.final_url == "https://careers.example/final"
    assert len(ok.redirect_chain) == 2
    assert all(s.closed for s in pool.streams)

    # Direct forbidden destination blocked before transport runs
    with pytest.raises(SSRFBlockedError):
        asyncio.run(client.fetch("http://127.0.0.1:8000/admin", method="GET"))

    # Redirect to metadata IP blocked before issuing hop 2
    with pytest.raises(SSRFBlockedError):
        asyncio.run(client.fetch("https://careers.example/to-private", method="GET"))


def test_rdap_enrichment_handles_success_timeout_http_error_malformed_and_transport_failure() -> None:
    norm = UrlNormalizationService().normalize("https://careers.example/intern")
    snapshot = DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.careers.example"])

    # 1. RDAP successful lookup
    old_date = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    ok_pool = _FakeHttpCorePool(
        lambda _req: (
            200,
            [(b"content-type", b"application/rdap+json")],
            [f'{{"events":[{{"eventAction":"registration","eventDate":"{old_date}"}}]}}'.encode()],
        )
    )
    ok_svc = DomainDnsService(
        dns_adapter=_StaticDnsAdapter(snapshot),
        safe_http_client=SafeHttpClient(
            dns_resolver=make_dns_resolver(_public_ip_dns),
            transport=_PinnedSSRFTransport(pool=ok_pool),  # type: ignore[arg-type]
            allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
        ),
        rdap_enabled=True,
    )
    ok_res = asyncio.run(ok_svc.analyze(norm))
    assert ok_res.rdap_status == CheckCoverageStatus.COMPLETED
    assert ok_res.domain_age_days is not None and ok_res.domain_age_days >= 399

    # 2. RDAP httpcore.ReadTimeout -> mapped to UpstreamTimeoutError -> RDAP unavailable (never crashes)
    timeout_pool = _FakeHttpCorePool(lambda _req: httpcore.ReadTimeout("rdap timed out"))
    timeout_svc = DomainDnsService(
        dns_adapter=_StaticDnsAdapter(snapshot),
        safe_http_client=SafeHttpClient(
            dns_resolver=make_dns_resolver(_public_ip_dns),
            transport=_PinnedSSRFTransport(pool=timeout_pool),  # type: ignore[arg-type]
            allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
        ),
        rdap_enabled=True,
    )
    timeout_res = asyncio.run(timeout_svc.analyze(norm))
    assert timeout_res.dns_resolved is True
    assert timeout_res.domain_age_days is None
    assert timeout_res.rdap_status == CheckCoverageStatus.UNAVAILABLE
    assert any("rdap" in lim.lower() for lim in timeout_res.limitations)

    # 3. RDAP HTTP 503 error
    err_http_pool = _FakeHttpCorePool(
        lambda _req: (503, [(b"content-type", b"application/json")], [b'{"error":"busy"}'])
    )
    err_http_res = asyncio.run(
        DomainDnsService(
            dns_adapter=_StaticDnsAdapter(snapshot),
            safe_http_client=SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=_PinnedSSRFTransport(pool=err_http_pool),  # type: ignore[arg-type]
                allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
            ),
            rdap_enabled=True,
        ).analyze(norm)
    )
    assert err_http_res.domain_age_days is None
    assert err_http_res.rdap_status == CheckCoverageStatus.UNAVAILABLE
    assert any("http 503" in lim.lower() for lim in err_http_res.limitations)

    # 4. RDAP malformed JSON (both corrupt bytes and non-dict JSON array)
    for bad_body in (b"{not-valid-json", b'["unexpected-list"]'):
        bad_json_pool = _FakeHttpCorePool(
            lambda _req, b=bad_body: (200, [(b"content-type", b"application/json")], [b])
        )
        bad_json_res = asyncio.run(
            DomainDnsService(
                dns_adapter=_StaticDnsAdapter(snapshot),
                safe_http_client=SafeHttpClient(
                    dns_resolver=make_dns_resolver(_public_ip_dns),
                    transport=_PinnedSSRFTransport(pool=bad_json_pool),  # type: ignore[arg-type]
                    allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
                ),
                rdap_enabled=True,
            ).analyze(norm)
        )
        assert bad_json_res.domain_age_days is None
        assert bad_json_res.rdap_status == CheckCoverageStatus.FAILED

    # 5. RDAP transport ConnectError via _PinnedSSRFTransport
    conn_err_pool = _FakeHttpCorePool(lambda _req: httpcore.ConnectError("connection reset"))
    conn_err_res = asyncio.run(
        DomainDnsService(
            dns_adapter=_StaticDnsAdapter(snapshot),
            safe_http_client=SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=_PinnedSSRFTransport(pool=conn_err_pool),  # type: ignore[arg-type]
                allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
            ),
            rdap_enabled=True,
        ).analyze(norm)
    )
    assert conn_err_res.domain_age_days is None
    assert conn_err_res.rdap_status == CheckCoverageStatus.UNAVAILABLE


def test_complete_url_scan_succeeds_gracefully_when_rdap_fails(tmp_path: Path) -> None:
    db_file = tmp_path / "rdap_resilience.db"
    settings = Settings(env="test", sqlite_path=str(db_file), require_api_auth=False)
    app = create_app(settings)

    rdap_fail_pool = _FakeHttpCorePool(lambda _req: httpcore.ConnectError("rdap unreachable"))
    page_ok_pool = _FakeHttpCorePool(
        lambda _req: (200, [(b"content-type", b"text/html")], [b"<html>Careers</html>"])
    )

    def override_url_pipeline() -> SharedUrlScanPipeline:
        return SharedUrlScanPipeline(
            normalizer=UrlNormalizationService(),
            threat_intel=ThreatIntelService(
                providers=[MockThreatIntelAdapter()],
                cache_repo=SqliteThreatCacheRepository(str(db_file)),
            ),
            domain_dns=DomainDnsService(
                dns_adapter=_StaticDnsAdapter(
                    DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])
                ),
                safe_http_client=SafeHttpClient(
                    dns_resolver=make_dns_resolver(_public_ip_dns),
                    transport=_PinnedSSRFTransport(pool=rdap_fail_pool),  # type: ignore[arg-type]
                    allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
                ),
                rdap_enabled=True,
            ),
            redirect_analysis=RedirectAnalysisService(
                safe_http_client=SafeHttpClient(
                    dns_resolver=make_dns_resolver(_public_ip_dns),
                    transport=_PinnedSSRFTransport(pool=page_ok_pool),  # type: ignore[arg-type]
                )
            ),
            risk_policy=RiskPolicyEngine(),
            metadata_repo=SqliteScanMetadataRepository(str(db_file)),
        )

    app.dependency_overrides[get_url_scan_pipeline] = override_url_pipeline

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "input_type": "url",
                "provenance": {"source": "browser_page", "page_url": "https://careers.example/intern"},
                "consent": {"consent_granted": True, "consent_scope": "on_demand_scan"},
                "primary_url": "https://careers.example/intern",
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.NO_KNOWN_THREAT_DETECTED.value
    assert body["urls"][0]["dns_resolved"] is True
    assert body["urls"][0]["domain_age_days"] is None
    assert "rdap_domain_age (unavailable/skipped)" in body["checks_not_performed"]
    assert any("rdap" in lim.lower() for lim in body["confidence_limitations"])
    assert "dns_lookup" in body["checks_performed"]
    assert "threat_intelligence" in body["checks_performed"]
    assert "safe_redirect_trace" in body["checks_performed"]
