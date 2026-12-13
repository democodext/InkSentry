"""Phase 9 tests for multi-source Threat Intel, circuit breaker, freshness cache,
compromised-path detection, campaign correlation, and shared-infrastructure safety.
"""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
import time

import httpx

from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.adapters.threat_intel.phishtank_adapter import PhishTankAdapter
from app.adapters.threat_intel.threatfox_adapter import ThreatFoxAdapter
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, IngestionSource, InputType, RiskStatus
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.domain_reputation import DomainReputationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    DomainObservationRecord,
    SqliteThreatCacheRepository,
    SqliteThreatCorrelationRepository,
    ThreatIndicatorRecord,
    hash_cache_key,
)


def test_threatfox_and_phishtank_adapters_handle_malicious_clean_and_errors() -> None:
    def _tf_handler(req: httpx.Request) -> httpx.Response:
        body = req.content.decode("utf-8")
        if "evil-campaign.example" in body:
            return httpx.Response(
                200,
                json={
                    "query_status": "ok",
                    "data": [{"id": "tf-101", "threat_type": "payload_delivery", "malware_printable": "LummaStealer"}],
                },
            )
        if "ratelimited.example" in body:
            return httpx.Response(429, text="rate limited")
        return httpx.Response(200, json={"query_status": "no_result"})

    tf = ThreatFoxAdapter("tf-secret-key", transport=httpx.MockTransport(_tf_handler))
    assert tf.is_configured is True

    async def _run() -> None:
        hit = await tf.lookup_url("https://evil-campaign.example/login", "evil-campaign.example", timeout_seconds=3.0)
        assert hit.status == "malicious"
        assert hit.campaign_id == "LummaStealer"
        assert hit.indicator_type == "domain"

        clean = await tf.lookup_url("https://good-site.example/", "good-site.example", timeout_seconds=3.0)
        assert clean.status == "clean"

        err = await tf.lookup_url("https://ratelimited.example/", "ratelimited.example", timeout_seconds=3.0)
        assert err.status == "error"

        def _pt_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                json={"results": {"in_database": True, "verified": True, "valid": True, "phish_id": "88912"}},
            )

        pt = PhishTankAdapter("pt-secret-key", transport=httpx.MockTransport(_pt_handler))
        pt_hit = await pt.lookup_url("https://phish-drop.example/", "phish-drop.example", timeout_seconds=3.0)
        assert pt_hit.status == "malicious"
        assert pt_hit.match_category == "VERIFIED_PHISHING"
        assert pt_hit.campaign_id == "phishtank:88912"

        pt_unconf = PhishTankAdapter(None)
        assert pt_unconf.is_configured is False
        assert (await pt_unconf.lookup_url("https://x.example/", "x.example", timeout_seconds=1.0)).status == "unconfigured"

    asyncio.run(_run())


def test_circuit_breaker_freshness_cache_and_provider_disagreement(tmp_path: Path) -> None:
    db_path = str(tmp_path / "phase9_ti.db")
    init_sqlite_schema(db_path)
    cache = SqliteThreatCacheRepository(db_path)

    failing = MockThreatIntelAdapter(provider_name="unstable_feed", simulate_error="HTTP 503", configured=True)
    malicious = MockThreatIntelAdapter(
        provider_name="google_web_risk",
        malicious_urls={"https://disputed-phish.example/auth"},
        configured=True,
    )
    clean_other = MockThreatIntelAdapter(provider_name="urlhaus", configured=True)

    svc = ThreatIntelService(
        providers=[failing, malicious, clean_other],
        cache_repo=cache,
        positive_ttl_seconds=100,
        negative_ttl_seconds=100,
        circuit_failure_threshold=2,
        circuit_reset_seconds=120.0,
    )

    async def _run() -> None:
        # Call 1 & 2 fail unstable_feed and trip circuit breaker while preserving malicious disagreement
        r1 = await svc.check_url("https://disputed-phish.example/auth", "disputed-phish.example")
        assert r1.coverage == CheckCoverageStatus.PARTIAL
        assert len(r1.findings) == 1
        f0 = r1.findings[0]
        assert f0.provider == "google_web_risk"
        assert f0.freshness == "live"
        assert f0.match_category == "SOCIAL_ENGINEERING"
        assert any("disagreed" in lim.lower() for lim in r1.limitations)

        # Trigger 2nd failure on unstable_feed using an uncached URL -> circuit opens
        await svc.check_url("https://other-clean.example/", "other-clean.example")
        assert svc.get_health_telemetry()["unstable_feed"].circuit_state == "open"
        calls_before = failing.call_count

        # 3rd call must short-circuit unstable_feed without invoking provider, and remain explicit error
        r3 = await svc.check_url("https://third-url.example/", "third-url.example")
        assert failing.call_count == calls_before
        unstable_v = next(v for v in r3.verdicts if v.provider == "unstable_feed")
        assert unstable_v.status == "error"
        assert "circuit breaker" in (unstable_v.error_reason or "").lower()

        # Near-expiry cache entry returns freshness="cached_stale"
        stale_key = "ti:google_web_risk:https://stale-phish.example/"
        await cache.set_entry(
            stale_key,
            "google_web_risk",
            {
                "status": "malicious",
                "matched_threats": ["MALWARE"],
                "reference": "GoogleWebRisk:MALWARE",
                "indicator_type": "url",
                "indicator_value": "stale-phish.example",
                "match_category": "MALWARE",
                "observed_at": datetime.now(timezone.utc).isoformat(),
                "confidence": "high",
            },
            ttl_seconds=10,  # <= 25% of positive_ttl_seconds=100 -> cached_stale!
        )
        r_stale = await svc.check_url("https://stale-phish.example/", "stale-phish.example")
        assert r_stale.findings[0].freshness == "cached_stale"
        assert any("stale" in lim.lower() for lim in r_stale.limitations)

    asyncio.run(_run())


def test_compromised_paths_campaign_correlation_and_safe_controls(tmp_path: Path) -> None:
    db_path = str(tmp_path / "phase9_rep.db")
    init_sqlite_schema(db_path)
    cache_repo = SqliteThreatCacheRepository(db_path)
    corr_repo = SqliteThreatCorrelationRepository(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            if "github.io" in hostname or "shared-cdn" in hostname:
                return DnsRecordsSnapshot(a_records=["185.199.108.153"], mx_records=[], txt_records=[])
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=[f"10 mx.{hostname}"], txt_records=["v=spf1 -all"])

    async def _pub(host: str, _p: int) -> list[str]:
        return ["185.199.108.153"] if ("github.io" in host or "shared-cdn" in host) else ["93.184.216.34"]

    def _http(req: httpx.Request) -> httpx.Response:
        if "rdap" in str(req.url):
            reg = (datetime.now(timezone.utc) - timedelta(days=1900)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(200, headers={"Content-Type": "application/rdap+json"}, json={"events": [{"eventAction": "registration", "eventDate": reg}]})
        if "short.example" in str(req.url):
            return httpx.Response(302, headers={"Location": "https://credential-drop.example/hr-login", "Content-Type": "text/html"})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>Portal</title></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    pipe = SharedUrlScanPipeline(
        normalizer=UrlNormalizationService(),
        threat_intel=ThreatIntelService(providers=[MockThreatIntelAdapter(configured=True)], cache_repo=cache_repo),
        domain_dns=DomainDnsService(dns_adapter=_Dns(), safe_http_client=safe_rdap, rdap_enabled=True),
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        reputation_service=DomainReputationService(correlation_repo=corr_repo),
        risk_policy=RiskPolicyEngine(),
    )

    async def _run() -> None:
        # 1. Aged compromised CMS credential path (/wp-content/hr-login.html) -> HIGH RISK
        cms_rep = await pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://aged-blog.example/wp-content/hr-login.html",
            )
        )
        assert cms_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
        assert any(f.signal_code == "REP_COMPROMISED_CMS_CREDENTIAL_PATH" for f in cms_rep.findings)
        assert cms_rep.urls[0].reputation is not None
        assert cms_rep.urls[0].reputation.compromised_path_suspected is True

        # 2. Historical campaign correlation & infrastructure drift -> HIGH RISK (not false KNOWN MALICIOUS)
        await corr_repo.upsert_indicator(
            ThreatIndicatorRecord(
                indicator_key=hash_cache_key("ind:domain:campaign-host.example"),
                indicator_type="domain",
                registrable_domain="campaign-host.example",
                campaign_id="phish-kit-2026",
                provider="threatfox",
                match_category="credential_harvesting",
                severity="high",
                observed_at=datetime.now(timezone.utc).isoformat(),
                expires_at_epoch=int(time.time()) + 3600,
            )
        )
        await corr_repo.record_domain_observation(
            DomainObservationRecord(
                observation_id="obs-prev",
                domain_sha256=hash_cache_key("campaign-host.example"),
                registrable_domain="campaign-host.example",
                resolved_ips=["151.101.1.69"],
                mx_records=[],
                spf_present=False,
                domain_age_days=1800,
                cert_summary="https_tls_present",
                last_reputation_status="NO KNOWN THREAT DETECTED",
                observed_at_epoch=int(time.time()) - 1000,
            )
        )
        corr_rep = await pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://campaign-host.example/portal",
            )
        )
        assert corr_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
        corr_finding = next(f for f in corr_rep.findings if f.signal_code == "CORR_KNOWN_CAMPAIGN_LINK")
        assert corr_finding.indicator_value == "phish-kit-2026"
        assert corr_finding.freshness == "historical"

        # 3. Legitimate generic login, shared GitHub Pages hosting, shared CDN IP, and Google SSO -> ALL NO KNOWN THREAT DETECTED
        for safe_url in (
            "https://vendor-corp.example/login",
            "https://oss-project.github.io/docs",
            "https://shared-cdn.example/careers",
            "https://accounts.google.com/signin/v2",
        ):
            safe_rep = await pipe.analyze_envelope(
                ContentEnvelope(
                    input_type=InputType.URL,
                    provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                    consent=ConsentMetadata(consent_granted=True),
                    primary_url=safe_url,
                )
            )
            assert safe_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED, f"False alarm on {safe_url}: {safe_rep.findings}"

    asyncio.run(_run())
