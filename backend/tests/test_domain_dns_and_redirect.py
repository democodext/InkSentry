"""Tests for DomainDnsService and RedirectAnalysisService (mocked DNS/RDAP/HTTPX)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone

import httpx

from app.schemas.common import CheckCoverageStatus
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.url_normalization import UrlNormalizationService


class _FakeDnsAdapter:
    def __init__(self, snapshot: DnsRecordsSnapshot) -> None:
        self._snapshot = snapshot

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        return self._snapshot


async def _public_ip_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_domain_dns_flags_newly_registered_domain_via_mocked_rdap() -> None:
    recent_date = (datetime.now(timezone.utc) - timedelta(days=5)).isoformat()

    def rdap_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/rdap+json"},
            json={"events": [{"eventAction": "registration", "eventDate": recent_date}]},
        )

    safe_http = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_ip_dns),
        transport=httpx.MockTransport(rdap_handler),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    svc = DomainDnsService(
        dns_adapter=_FakeDnsAdapter(DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mail.example"])),
        safe_http_client=safe_http,
        rdap_enabled=True,
    )

    norm = UrlNormalizationService().normalize("https://new-offer.example/apply")
    res = asyncio.run(svc.analyze(norm))

    assert res.dns_resolved is True
    assert res.domain_age_days is not None and res.domain_age_days <= 6
    assert any(f.signal_code == "RULE_NEWLY_REGISTERED_DOMAIN" for f in res.findings)


def test_domain_dns_handles_nxdomain_and_failures_without_claiming_malicious() -> None:
    norm = UrlNormalizationService().normalize("https://missing-domain.example/")

    nx_svc = DomainDnsService(
        dns_adapter=_FakeDnsAdapter(DnsRecordsSnapshot(nxdomain=True)),
        rdap_enabled=False,
    )
    nx_res = asyncio.run(nx_svc.analyze(norm))
    assert nx_res.dns_resolved is False
    assert any(f.signal_code == "DNS_NXDOMAIN" for f in nx_res.findings)

    err_svc = DomainDnsService(
        dns_adapter=_FakeDnsAdapter(DnsRecordsSnapshot(lookup_error="DNS query timed out")),
        rdap_enabled=False,
    )
    err_res = asyncio.run(err_svc.analyze(norm))
    assert err_res.dns_status == CheckCoverageStatus.FAILED
    assert err_res.findings == []
    assert any("timed out" in lim.lower() for lim in err_res.limitations)


def test_domain_dns_flags_private_ip_resolution() -> None:
    norm = UrlNormalizationService().normalize("https://internal-dns.example/")
    svc = DomainDnsService(
        dns_adapter=_FakeDnsAdapter(DnsRecordsSnapshot(a_records=["10.0.0.15"])),
        rdap_enabled=False,
    )
    res = asyncio.run(svc.analyze(norm))
    assert any(f.signal_code == "DNS_RESOLVES_TO_PRIVATE_IP" for f in res.findings)


def test_redirect_analysis_traces_cross_domain_and_downgrade() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "short.example":
            return httpx.Response(302, headers={"Location": "http://dest.example/landing"})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html>ok</html>")

    safe_http = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_ip_dns),
        transport=httpx.MockTransport(handler),
    )
    svc = RedirectAnalysisService(safe_http)
    norm = UrlNormalizationService().normalize("https://short.example/go")
    res = asyncio.run(svc.analyze(norm))

    assert res.final_url == "http://dest.example/landing"
    assert res.redirect_chain == ["https://short.example/go", "http://dest.example/landing"]
    codes = {f.signal_code for f in res.findings}
    assert "REDIR_CROSS_DOMAIN" in codes
    assert "REDIR_HTTPS_DOWNGRADE" in codes


def test_redirect_analysis_detects_loops_ssrf_and_disallowed_mime_types() -> None:
    norm = UrlNormalizationService().normalize("https://loop.example/a")

    def loop_handler(request: httpx.Request) -> httpx.Response:
        if request.url.path == "/a":
            return httpx.Response(302, headers={"Location": "https://loop.example/b"})
        return httpx.Response(302, headers={"Location": "https://loop.example/a"})

    loop_res = asyncio.run(
        RedirectAnalysisService(
            SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=httpx.MockTransport(loop_handler),
            )
        ).analyze(norm)
    )
    assert any(f.signal_code == "REDIR_LOOP_DETECTED" for f in loop_res.findings)

    def ssrf_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    ssrf_res = asyncio.run(
        RedirectAnalysisService(
            SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=httpx.MockTransport(ssrf_handler),
            )
        ).analyze(norm)
    )
    assert any(f.signal_code == "REDIR_SSRF_BLOCKED" for f in ssrf_res.findings)

    def mime_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/x-msdownload"},
            content=b"MZ",
        )

    mime_res = asyncio.run(
        RedirectAnalysisService(
            SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=httpx.MockTransport(mime_handler),
            )
        ).analyze(norm)
    )
    assert any(f.signal_code == "REDIR_UNSUPPORTED_CONTENT_TYPE" for f in mime_res.findings)
