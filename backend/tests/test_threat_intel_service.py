"""Tests for ThreatIntelPort adapters, ThreatIntelService caching, TTL expiry, and timeouts."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import sqlite3
from pathlib import Path

import httpx

from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.adapters.threat_intel.urlhaus_adapter import UrlhausAdapter
from app.adapters.threat_intel.webrisk_adapter import GoogleWebRiskAdapter
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, RiskStatus
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository, hash_cache_key


def test_unconfigured_live_adapters_report_unconfigured_without_fake_hits() -> None:
    webrisk = GoogleWebRiskAdapter(api_key=None)
    urlhaus = UrlhausAdapter(auth_key="")

    assert webrisk.is_configured is False
    assert urlhaus.is_configured is False

    svc = ThreatIntelService(providers=[webrisk, urlhaus])
    res = asyncio.run(svc.check_url("https://example.com/", "example.com"))
    assert res.any_provider_configured is False
    assert res.coverage == CheckCoverageStatus.UNAVAILABLE
    assert res.hits == []
    assert any("no live threat-intelligence provider" in lim.lower() for lim in res.limitations)


def test_webrisk_and_urlhaus_adapters_normalize_mocked_http_responses() -> None:
    def webrisk_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"threat": {"threatTypes": ["SOCIAL_ENGINEERING"]}})

    def urlhaus_handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json={"query_status": "no_results"})

    webrisk = GoogleWebRiskAdapter(
        api_key="test-key",
        transport=httpx.MockTransport(webrisk_handler),
    )
    urlhaus = UrlhausAdapter(
        auth_key="test-auth",
        transport=httpx.MockTransport(urlhaus_handler),
    )

    svc = ThreatIntelService(providers=[webrisk, urlhaus])
    res = asyncio.run(svc.check_url("https://phish.example/login", "phish.example"))
    assert res.providers_checked == 2
    assert res.hits == ["google_web_risk:SOCIAL_ENGINEERING"]
    assert res.findings[0].signal_code == "TI_MALICIOUS_MATCH"
    assert res.findings[0].evidence_strength == EvidenceStrength.STRONG


def test_cache_hits_separate_ttls_and_expiry_behavior(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_cache.db")
    init_sqlite_schema(db_path)
    cache_repo = SqliteThreatCacheRepository(db_path)

    bad_url = "https://malicious.example/payload"
    clean_url = "https://clean.example/jobs"
    mock = MockThreatIntelAdapter(malicious_urls={bad_url})

    svc = ThreatIntelService(
        providers=[mock],
        cache_repo=cache_repo,
        positive_ttl_seconds=1800,
        negative_ttl_seconds=300,
    )

    # First lookup hits provider; second lookup hits SHA-256 cache
    r1 = asyncio.run(svc.check_url(bad_url, "malicious.example"))
    r2 = asyncio.run(svc.check_url(bad_url, "malicious.example"))
    assert len(r1.hits) == 1
    assert len(r2.hits) == 1
    assert r2.verdicts[0].from_cache is True
    assert mock.call_count == 1

    # Negative (clean) URL also caches with negative TTL
    c1 = asyncio.run(svc.check_url(clean_url, "clean.example"))
    c2 = asyncio.run(svc.check_url(clean_url, "clean.example"))
    assert c1.hits == []
    assert c2.verdicts[0].from_cache is True
    assert mock.call_count == 2

    # Force cache entry expiration and verify expired entry is NOT reused
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "UPDATE threat_cache SET expires_at_epoch = 1 WHERE cache_key_sha256 = ?",
            (hash_cache_key(f"ti:mock_threat_intel:{bad_url}"),),
        )
        conn.commit()

    r3 = asyncio.run(svc.check_url(bad_url, "malicious.example"))
    assert r3.verdicts[0].from_cache is False
    assert mock.call_count == 3


def test_provider_timeouts_and_errors_are_never_cached(tmp_path: Path) -> None:
    db_path = str(tmp_path / "ti_err_cache.db")
    init_sqlite_schema(db_path)
    cache_repo = SqliteThreatCacheRepository(db_path)

    timeout_provider = MockThreatIntelAdapter(
        provider_name="timeout_ti",
        simulate_timeout=True,
    )
    svc = ThreatIntelService(
        providers=[timeout_provider],
        cache_repo=cache_repo,
        timeout_seconds=0.1,
    )

    res = asyncio.run(svc.check_url("https://example.com/", "example.com"))
    assert res.coverage == CheckCoverageStatus.FAILED
    assert res.providers_checked == 0
    assert res.providers_failed == 1

    # Ensure failed/timed-out lookups were NEVER written to cache
    assert asyncio.run(cache_repo.get_valid("ti:timeout_ti:https://example.com/")) is None


def _build_url_pipeline_with_providers(
    tmp_path: Path,
    providers: list,
    *,
    timeout_seconds: float = 2.0,
) -> tuple[SharedUrlScanPipeline, SqliteThreatCacheRepository]:
    db_file = str(tmp_path / "ti_pipeline.db")
    init_sqlite_schema(db_file)
    cache_repo = SqliteThreatCacheRepository(db_file)
    meta_repo = SqliteScanMetadataRepository(db_file)

    class _StaticDns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])

    async def _pub_dns(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    old_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()

    def ok_http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html>ok</html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub_dns), transport=httpx.MockTransport(ok_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub_dns),
        transport=httpx.MockTransport(ok_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    pipeline = SharedUrlScanPipeline(
        normalizer=UrlNormalizationService(),
        threat_intel=ThreatIntelService(
            providers=providers,
            cache_repo=cache_repo,
            timeout_seconds=timeout_seconds,
        ),
        domain_dns=DomainDnsService(dns_adapter=_StaticDns(), safe_http_client=safe_rdap, rdap_enabled=True),
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=meta_repo,
    )
    return pipeline, cache_repo


def test_webrisk_header_auth_and_error_modes_never_cache_or_treat_malformed_as_clean(
    tmp_path: Path,
) -> None:
    db_path = str(tmp_path / "ti_errors.db")
    init_sqlite_schema(db_path)
    cache_repo = SqliteThreatCacheRepository(db_path)

    seen_headers: dict[str, str] = {}
    seen_query_keys: list[str] = []

    def auth_fail_webrisk(req: httpx.Request) -> httpx.Response:
        seen_headers["x-goog-api-key"] = req.headers.get("x-goog-api-key", "")
        seen_query_keys.extend(req.url.params.keys())
        return httpx.Response(403, json={"error": {"status": "PERMISSION_DENIED"}})

    def rate_limit_urlhaus(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(429, text="Too Many Requests")

    webrisk_403 = GoogleWebRiskAdapter(api_key="wr-secret-key-1234", transport=httpx.MockTransport(auth_fail_webrisk))
    urlhaus_429 = UrlhausAdapter(auth_key="uh-secret-key-1234", transport=httpx.MockTransport(rate_limit_urlhaus))

    svc = ThreatIntelService(providers=[webrisk_403, urlhaus_429], cache_repo=cache_repo)
    res = asyncio.run(svc.check_url("https://example.org/login", "example.org"))

    # Key sent in header, NEVER in URL query string
    assert seen_headers["x-goog-api-key"] == "wr-secret-key-1234"
    assert "key" not in seen_query_keys
    assert res.coverage == CheckCoverageStatus.FAILED
    assert res.providers_checked == 0
    assert res.providers_failed == 2
    assert any("authentication failed" in lim.lower() for lim in res.limitations)
    assert any("rate limit exceeded" in lim.lower() for lim in res.limitations)
    assert "wr-secret-key-1234" not in " ".join(res.limitations)
    assert "uh-secret-key-1234" not in " ".join(res.limitations)
    assert asyncio.run(cache_repo.get_valid("ti:google_web_risk:https://example.org/login")) is None
    assert asyncio.run(cache_repo.get_valid("ti:urlhaus:https://example.org/login")) is None

    # Malformed 200 JSON responses must return error, never clean
    malformed_wr_list = GoogleWebRiskAdapter(
        api_key="wr-key",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json=["not-a-dict"])),
    )
    malformed_wr_threat = GoogleWebRiskAdapter(
        api_key="wr-key",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"threat": {"threatTypes": "bad"}})),
    )
    uh_invalid_url = UrlhausAdapter(
        auth_key="uh-key",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"query_status": "invalid_url"})),
    )
    for adapter in (malformed_wr_list, malformed_wr_threat, uh_invalid_url):
        v = asyncio.run(adapter.lookup_url("https://example.org/x", "example.org", timeout_seconds=1.0))
        assert v.status == "error"


def test_pipeline_verdicts_across_clean_malicious_conflict_partial_and_both_unavailable(
    tmp_path: Path,
) -> None:
    target = "https://check.example.org/offer"

    # 1. Clean URL across both configured providers -> NO KNOWN THREAT DETECTED + non-guarantee note
    wr_clean = GoogleWebRiskAdapter(api_key="k1", transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={})))
    uh_clean = UrlhausAdapter(
        auth_key="k2",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"query_status": "no_results"})),
    )
    pipe_clean, _ = _build_url_pipeline_with_providers(tmp_path / "clean", [wr_clean, uh_clean])
    rep_clean = asyncio.run(pipe_clean.analyze_envelope(
        __import__("app.schemas.ingestion", fromlist=["ContentEnvelope"]).ContentEnvelope(
            input_type="url",
            provenance={"source": "manual_paste"},
            consent={"consent_granted": True},
            primary_url=target,
        )
    ))
    assert rep_clean.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert "threat_intelligence" in rep_clean.checks_performed
    assert any("absence of a match never proves" in lim.lower() for lim in rep_clean.confidence_limitations)

    # 2. Both providers confirm malicious -> KNOWN MALICIOUS, deduplicated into 1 correlation_group finding
    wr_bad = GoogleWebRiskAdapter(
        api_key="k1",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"threat": {"threatTypes": ["MALWARE"]}})),
    )
    uh_bad = UrlhausAdapter(
        auth_key="k2",
        transport=httpx.MockTransport(lambda _r: httpx.Response(200, json={"query_status": "ok", "threat": "malware_download", "id": "42"})),
    )
    pipe_bad, _ = _build_url_pipeline_with_providers(tmp_path / "bad", [wr_bad, uh_bad])
    from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance
    from app.schemas.common import IngestionSource, InputType

    env = ContentEnvelope(
        input_type=InputType.URL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        primary_url=target,
    )
    rep_bad = asyncio.run(pipe_bad.analyze_envelope(env))
    assert rep_bad.status == RiskStatus.KNOWN_MALICIOUS
    assert len([f for f in rep_bad.findings if f.signal_code == "TI_MALICIOUS_MATCH"]) == 1
    assert len(rep_bad.urls[0].threat_intel_hits) == 2

    # 3. Conflicting provider responses (Web Risk malicious, URLhaus clean) -> KNOWN MALICIOUS + disagreement noted
    pipe_conflict, _ = _build_url_pipeline_with_providers(tmp_path / "conflict", [wr_bad, uh_clean])
    rep_conflict = asyncio.run(pipe_conflict.analyze_envelope(env))
    assert rep_conflict.status == RiskStatus.KNOWN_MALICIOUS
    assert any("disagreed" in lim.lower() for lim in rep_conflict.confidence_limitations)

    # 4. Partial threat intelligence coverage (Web Risk clean, URLhaus HTTP 429) -> discloses partial failure & caches only clean
    uh_429 = UrlhausAdapter(auth_key="k2", transport=httpx.MockTransport(lambda _r: httpx.Response(429)))
    pipe_partial, partial_cache = _build_url_pipeline_with_providers(tmp_path / "partial", [wr_clean, uh_429])
    rep_partial = asyncio.run(pipe_partial.analyze_envelope(env))
    assert rep_partial.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert "threat_intelligence" in rep_partial.checks_performed
    assert any("urlhaus failed/unavailable" in item.lower() for item in rep_partial.checks_not_performed)
    assert asyncio.run(partial_cache.get_valid(f"ti:google_web_risk:{target}")) is not None
    assert asyncio.run(partial_cache.get_valid(f"ti:urlhaus:{target}")) is None

    # 5. Both providers unavailable (timeout + 503) -> UNABLE TO VERIFY
    wr_timeout = GoogleWebRiskAdapter(
        api_key="k1",
        transport=httpx.MockTransport(lambda _r: (_ for _ in ()).throw(httpx.ReadTimeout("timeout"))),
    )
    uh_503 = UrlhausAdapter(auth_key="k2", transport=httpx.MockTransport(lambda _r: httpx.Response(503)))
    pipe_down, down_cache = _build_url_pipeline_with_providers(tmp_path / "down", [wr_timeout, uh_503])
    rep_down = asyncio.run(pipe_down.analyze_envelope(env))
    assert rep_down.status == RiskStatus.UNABLE_TO_VERIFY
    assert "threat_intelligence (provider failed/timed out)" in rep_down.checks_not_performed
    assert asyncio.run(down_cache.get_valid(f"ti:google_web_risk:{target}")) is None
    assert asyncio.run(down_cache.get_valid(f"ti:urlhaus:{target}")) is None
