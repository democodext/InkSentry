"""End-to-end tests for POST /api/v1/analyze/url and universal POST /api/v1/analyze."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.dependencies import (
    get_email_orchestrator,
    get_opportunity_orchestrator,
    get_url_scan_pipeline,
)
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import RiskStatus
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository


class _StaticDnsAdapter:
    def __init__(self, snapshot: DnsRecordsSnapshot) -> None:
        self._snapshot = snapshot

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        return self._snapshot


async def _public_ip_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def _build_test_app(
    tmp_path: Path,
    *,
    malicious_urls: set[str] | None = None,
    simulate_ti_timeout: bool = False,
    http_handler=None,
    dns_snapshot: DnsRecordsSnapshot | None = None,
    require_auth: bool = False,
    auth_tokens: str | None = None,
    rate_limit: int = 30,
):
    db_file = tmp_path / "stage2_test.db"
    settings = Settings(
        env="test",
        sqlite_path=str(db_file),
        require_api_auth=require_auth,
        api_auth_tokens=auth_tokens,  # type: ignore[arg-type]
        rate_limit_per_minute=rate_limit,
    )
    app = create_app(settings)

    def default_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html>ok</html>")

    old_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()

    def rdap_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "application/rdap+json"},
            json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
        )

    def override_pipeline() -> SharedUrlScanPipeline:
        mock_ti = MockThreatIntelAdapter(
            malicious_urls=malicious_urls or set(),
            simulate_timeout=simulate_ti_timeout,
        )
        cache_repo = SqliteThreatCacheRepository(str(db_file))
        metadata_repo = SqliteScanMetadataRepository(str(db_file))
        return SharedUrlScanPipeline(
            normalizer=UrlNormalizationService(),
            threat_intel=ThreatIntelService(
                providers=[mock_ti],
                cache_repo=cache_repo,
                timeout_seconds=0.1 if simulate_ti_timeout else 4.0,
            ),
            domain_dns=DomainDnsService(
                dns_adapter=_StaticDnsAdapter(
                    dns_snapshot or DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])
                ),
                safe_http_client=SafeHttpClient(
                    dns_resolver=make_dns_resolver(_public_ip_dns),
                    transport=httpx.MockTransport(rdap_handler),
                    allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
                ),
            ),
            redirect_analysis=RedirectAnalysisService(
                safe_http_client=SafeHttpClient(
                    dns_resolver=make_dns_resolver(_public_ip_dns),
                    transport=httpx.MockTransport(http_handler or default_handler),
                )
            ),
            risk_policy=RiskPolicyEngine(),
            metadata_repo=metadata_repo,
        )

    def override_opportunity() -> OpportunityAnalysisOrchestrator:
        url_pipe = override_pipeline()
        normalizer = UrlNormalizationService()
        safe_http = SafeHttpClient(
            dns_resolver=make_dns_resolver(_public_ip_dns),
            transport=httpx.MockTransport(http_handler or default_handler),
        )
        dns_svc = DomainDnsService(
            dns_adapter=_StaticDnsAdapter(
                dns_snapshot or DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])
            ),
            safe_http_client=SafeHttpClient(
                dns_resolver=make_dns_resolver(_public_ip_dns),
                transport=httpx.MockTransport(rdap_handler),
                allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
            ),
        )
        return OpportunityAnalysisOrchestrator(
            classifier=ContextClassifier(),
            extractor=OpportunityExtractionService(),
            signal_engine=OpportunitySignalEngine(),
            company_verifier=CompanyVerificationService(
                normalizer=normalizer,
                domain_dns=dns_svc,
                safe_http_client=safe_http,
            ),
            recruiter_verifier=RecruiterVerificationService(
                normalizer=normalizer,
                domain_dns=dns_svc,
            ),
            url_pipeline=url_pipe,
            risk_policy=RiskPolicyEngine(),
            ai_adapter=NullDeterministicAIAdapter(),
            metadata_repo=SqliteScanMetadataRepository(str(db_file)),
        )

    def override_email() -> EmailAnalysisOrchestrator:
        opp = override_opportunity()
        dns_adapter = _StaticDnsAdapter(
            dns_snapshot or DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"])
        )
        return EmailAnalysisOrchestrator(
            email_auth_service=EmailAuthenticationService(dns_adapter=dns_adapter),
            opportunity_orchestrator=opp,
            risk_policy=RiskPolicyEngine(),
            metadata_repo=SqliteScanMetadataRepository(str(db_file)),
        )

    app.dependency_overrides[get_url_scan_pipeline] = override_pipeline
    app.dependency_overrides[get_opportunity_orchestrator] = override_opportunity
    app.dependency_overrides[get_email_orchestrator] = override_email
    return app


def test_analyze_url_normal_url_returns_no_known_threat_with_limitations(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/analyze/url",
            json={"url": "https://careers.example.com/internships", "source_context": "whatsapp"},
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.NO_KNOWN_THREAT_DETECTED.value
    assert "threat_intelligence" in body["checks_performed"]
    assert any("not a guarantee of safety" in item.lower() for item in body["confidence_limitations"])
    assert body["urls"][0]["dns_resolved"] is True
    assert body["urls"][0]["domain_age_days"] >= 800


def test_analyze_url_malformed_returns_422(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze/url", json={"url": "not-a-valid-url"})

    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


def test_analyze_url_catches_known_malicious_redirect_destination(tmp_path: Path) -> None:
    malicious_target = "https://evil-phish.example/steal"

    def redir_handler(request: httpx.Request) -> httpx.Response:
        if request.url.host == "bit.ly":
            return httpx.Response(302, headers={"Location": malicious_target})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html>login</html>")

    app = _build_test_app(
        tmp_path,
        malicious_urls={malicious_target},
        http_handler=redir_handler,
    )
    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze/url", json={"url": "https://bit.ly/3abc"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.KNOWN_MALICIOUS.value
    assert "mock_threat_intel:SOCIAL_ENGINEERING" in body["urls"][0]["threat_intel_hits"]
    assert body["urls"][0]["final_url"] == malicious_target


def test_analyze_url_returns_unable_to_verify_on_provider_timeout(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path, simulate_ti_timeout=True)
    with TestClient(app) as client:
        resp = client.post("/api/v1/analyze/url", json={"url": "https://example.org/offer"})

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == RiskStatus.UNABLE_TO_VERIFY.value
    assert any("timed out" in lim.lower() for lim in body["confidence_limitations"])


def test_universal_analyze_endpoint_routes_content_envelope_and_validates_consent(tmp_path: Path) -> None:
    app = _build_test_app(tmp_path)
    with TestClient(app) as client:
        no_consent = client.post(
            "/api/v1/analyze",
            json={
                "input_type": "url",
                "provenance": {"source": "browser_link"},
                "consent": {"consent_granted": False},
                "primary_url": "https://example.org/",
            },
        )
        assert no_consent.status_code == 422

        email_env = client.post(
            "/api/v1/analyze",
            json={
                "input_type": "email",
                "provenance": {"source": "manual_paste"},
                "consent": {"consent_granted": True},
                "sender_email": "hr@fake-interns.example",
                "text_content": "Guaranteed internship! Pay Rs 1500 registration fee now.",
            },
        )
        assert email_env.status_code == 200
        assert email_env.json()["status"] == RiskStatus.HIGH_RISK_SUSPICIOUS.value
        assert email_env.json()["context_category"] == "email"

        ok = client.post(
            "/api/v1/analyze",
            json={
                "input_type": "url",
                "provenance": {"source": "browser_link", "platform_hint": "linkedin"},
                "consent": {"consent_granted": True, "consent_scope": "on_demand_scan"},
                "primary_url": "https://amaz0n-intern.example/apply",
            },
        )
        assert ok.status_code == 200
        assert ok.json()["status"] == RiskStatus.HIGH_RISK_SUSPICIOUS.value
        assert ok.json()["claims"]["source_platform"] == "linkedin"


def test_analyze_endpoints_enforce_authentication_and_keep_health_compatible(tmp_path: Path) -> None:
    app = _build_test_app(
        tmp_path,
        require_auth=True,
        auth_tokens="secret-stage2-token",
    )
    with TestClient(app) as client:
        health = client.get("/api/v1/health")
        unauth = client.post("/api/v1/analyze/url", json={"url": "https://example.org/"})
        authed = client.post(
            "/api/v1/analyze/url",
            headers={"Authorization": "Bearer secret-stage2-token"},
            json={"url": "https://example.org/"},
        )

    assert health.status_code == 200
    assert health.json()["status"] == "ok"
    assert unauth.status_code == 401
    assert unauth.json()["error"]["code"] == "UNAUTHORIZED"
    assert authed.status_code == 200
