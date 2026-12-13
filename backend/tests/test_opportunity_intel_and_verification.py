"""Stage 3 integration & unit tests for OpportunitySignalEngine, Verification, URL reuse, and /analyze."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.dependencies import get_opportunity_orchestrator, get_url_scan_pipeline
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import (
    EvidenceStrength,
    IngestionSource,
    InputType,
    RiskStatus,
    Severity,
    SourceType,
    VerificationStatus,
)
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance
from app.opportunity_intel.user_content_hosts import (
    DEFAULT_USER_CONTENT_HOSTING_RULES,
    is_user_content_hosting_url,
)
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository


class _StaticDnsByHost:
    def __init__(self, mapping: dict[str, DnsRecordsSnapshot]) -> None:
        self._mapping = mapping

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        return self._mapping.get(
            hostname,
            DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mail.example"]),
        )


async def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_user_content_hosting_rules_are_configurable_and_cover_shared_hosts() -> None:
    settings = Settings(
        _env_file=None,
        user_content_hosting_rules="forms.example.org/application",
    )
    assert settings.parsed_user_content_hosting_rules == ("forms.example.org/application",)

    default_hosts = (
        "https://sites.google.com/view/sample",
        "https://docs.google.com/forms/d/e/sample",
        "https://forms.gle/sample",
        "https://drive.google.com/file/d/sample",
        "https://person.github.io/project",
        "https://person.blogspot.com/post",
        "https://person.wixsite.com/site",
        "https://person.weebly.com",
        "https://person.notion.site/page",
        "https://linktr.ee/sample",
        "https://wa.me/1234567890",
        "https://t.me/sample",
    )
    assert all(
        is_user_content_hosting_url(url, DEFAULT_USER_CONTENT_HOSTING_RULES)
        for url in default_hosts
    )
    assert not is_user_content_hosting_url(
        "https://docs.google.com/document/d/sample",
        DEFAULT_USER_CONTENT_HOSTING_RULES,
    )
    assert not is_user_content_hosting_url(
        "https://google.com/",
        DEFAULT_USER_CONTENT_HOSTING_RULES,
    )
    assert is_user_content_hosting_url(
        "https://forms.example.org/application",
        ("forms.example.org/application",),
    )


def _build_orchestrator(
    tmp_path: Path,
    *,
    malicious_urls: set[str] | None = None,
    simulate_ti_timeout: bool = False,
    dns_map: dict[str, DnsRecordsSnapshot] | None = None,
    http_handler=None,
) -> OpportunityAnalysisOrchestrator:
    db_file = str(tmp_path / "stage3.db")
    init_sqlite_schema(db_file)
    old_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()

    def default_http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=b"<html><title>Acme Corp Careers</title></html>",
        )

    handler = http_handler or default_http
    safe_http = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(handler),
    )
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(handler),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )

    dns_svc = DomainDnsService(
        dns_adapter=_StaticDnsByHost(dns_map or {}),
        safe_http_client=safe_rdap,
        rdap_enabled=True,
    )
    normalizer = UrlNormalizationService()
    url_pipe = SharedUrlScanPipeline(
        normalizer=normalizer,
        threat_intel=ThreatIntelService(
            providers=[
                MockThreatIntelAdapter(
                    malicious_urls=malicious_urls or set(),
                    simulate_timeout=simulate_ti_timeout,
                )
            ],
            cache_repo=SqliteThreatCacheRepository(db_file),
            timeout_seconds=0.1 if simulate_ti_timeout else 4.0,
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(db_file),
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
        metadata_repo=SqliteScanMetadataRepository(db_file),
    )


def test_user_content_host_does_not_corroborate_company_and_emits_one_weak_finding(
    tmp_path: Path,
) -> None:
    orch = _build_orchestrator(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.INTERNSHIP_OPPORTUNITY,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        title="Software Engineering Internship - Google",
        sender_email="jobs@google.com",
        text_content=(
            "Company: Google\nSoftware Engineering Internship. "
            "Apply at https://sites.google.com/view/google-careers"
        ),
    )

    report = asyncio.run(orch.analyze_envelope(env))

    hosting_urls = [url for url in report.urls if "sites.google.com" in url.raw_url]
    assert len(hosting_urls) == 1
    assert hosting_urls[0].is_user_content_hosting is True
    assert hosting_urls[0].destination_kind == "unknown_destination"
    hosting_findings = [
        finding for finding in report.findings
        if finding.signal_code == "OPP_USER_CONTENT_HOSTING_LINK"
    ]
    assert len(hosting_findings) == 1
    finding = hosting_findings[0]
    assert finding.severity == Severity.LOW
    assert finding.evidence_strength == EvidenceStrength.WEAK
    assert finding.source_type == SourceType.DETERMINISTIC_RULE
    assert finding.correlation_group == "application_destination"
    assert finding.description == (
        "This link points to a page anyone can create on a free hosting service, "
        "so it does not show the organization published it."
    )
    assert not any(
        claim.startswith("Application destination")
        for claim in (report.company_verification.verified_claims if report.company_verification else [])
    )
    assert not any(
        source == "app_dest:google.com"
        for source in (report.company_verification.sources_checked if report.company_verification else [])
    )
    assert not any(
        finding.signal_code == "OPP_GENERIC_FORM_APPLICATION"
        for finding in report.findings
    )


def test_legitimate_internship_is_corroborated_and_not_flagged_for_high_stipend(tmp_path: Path) -> None:
    orch = _build_orchestrator(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.INTERNSHIP_OPPORTUNITY,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        title="Software Engineering Intern - Acme Corp",
        sender_email="talent@acmecorp.example",
        text_content=(
            "Company: Acme Corp\n"
            "Role: Software Engineering Intern\n"
            "Stipend: Rs 80,000/month\n"
            "Selection process includes coding assessment and two technical interviews.\n"
            "Apply on our official portal: https://acmecorp.example/careers/intern\n"
        ),
    )
    report = asyncio.run(orch.analyze_envelope(env))

    assert report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert report.company_verification is not None
    assert report.company_verification.status == VerificationStatus.CORROBORATED
    assert report.recruiter_verification is not None
    assert report.recruiter_verification.status == VerificationStatus.CORROBORATED
    assert len(report.urls) == 1
    assert any("not a guarantee of safety" in lim.lower() for lim in report.confidence_limitations)


def test_registration_fee_otp_and_payment_scams_flagged_high_risk(tmp_path: Path) -> None:
    orch = _build_orchestrator(tmp_path)

    fee_env = ContentEnvelope(
        input_type=InputType.RECRUITMENT_MESSAGE,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="hr.desk@gmail.com",
        text_content=(
            "Dear Candidate, Congratulations! Guaranteed selection at Acme Corp.\n"
            "Pay Rs 1,499 registration fee via UPI within 2 hours to confirm your seat at https://forms.gle/pay123"
        ),
    )
    fee_report = asyncio.run(orch.analyze_envelope(fee_env))
    assert fee_report.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    codes = {f.signal_code for f in fee_report.findings}
    assert "OPP_REGISTRATION_OR_UPFRONT_FEE" in codes
    assert "OPP_GUARANTEED_SELECTION_CLAIM" in codes
    assert "OPP_FREE_WEBMAIL_RECRUITER" in codes

    otp_env = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="Internship verification: Please share your OTP and login password to activate onboarding.",
    )
    otp_report = asyncio.run(orch.analyze_envelope(otp_env))
    assert otp_report.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert any(f.signal_code == "OPP_CREDENTIAL_OR_OTP_REQUEST" for f in otp_report.findings)


def test_real_company_with_fake_recruiter_and_malicious_application_url(tmp_path: Path) -> None:
    malicious_app = "https://evil-steal.example/apply"

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            old_date = (datetime.now(timezone.utc) - timedelta(days=500)).isoformat()
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        if req.url.host == "short.example":
            return httpx.Response(302, headers={"Location": malicious_app})
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>Acme Corp</title></html>")

    orch = _build_orchestrator(
        tmp_path,
        malicious_urls={malicious_app},
        http_handler=handler,
    )
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="recruiter@acmecorp.example",
        reply_to_email="fraudster99@gmail.com",
        text_content="Internship at Acme Corp. Apply now at https://short.example/intern",
    )
    report = asyncio.run(orch.analyze_envelope(env))

    assert report.company_verification is not None
    assert report.company_verification.status == VerificationStatus.CORROBORATED
    assert report.recruiter_verification is not None
    assert report.recruiter_verification.status == VerificationStatus.CONTRADICTED
    assert report.status == RiskStatus.KNOWN_MALICIOUS
    assert report.urls[0].final_url == malicious_app


def test_lookalike_company_domain_and_unavailable_sources(tmp_path: Path) -> None:
    orch = _build_orchestrator(
        tmp_path,
        dns_map={"no-mx.example": DnsRecordsSnapshot(lookup_error="DNS timed out")},
    )
    lookalike_env = ContentEnvelope(
        input_type=InputType.OPPORTUNITY,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="hr@amaz0n-intern-onboarding.example",
        text_content="Internship Role: Cloud Intern at Amazon. Apply at https://amaz0n-intern-onboarding.example/apply",
    )
    lookalike_rep = asyncio.run(orch.analyze_envelope(lookalike_env))
    assert lookalike_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert lookalike_rep.company_verification is not None
    assert lookalike_rep.company_verification.status == VerificationStatus.CONTRADICTED

    unavail_env = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="Internship opportunity open. Contact our team for details.",
    )
    unavail_rep = asyncio.run(orch.analyze_envelope(unavail_env))
    assert unavail_rep.status == RiskStatus.UNABLE_TO_VERIFY


def test_api_analyze_supports_page_and_opportunity_envelopes(tmp_path: Path) -> None:
    db_file = tmp_path / "api_stage3.db"
    settings = Settings(env="test", sqlite_path=str(db_file))
    app = create_app(settings)
    orch = _build_orchestrator(tmp_path)

    app.dependency_overrides[get_opportunity_orchestrator] = lambda: orch
    app.dependency_overrides[get_url_scan_pipeline] = lambda: orch._url_pipeline

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/analyze",
            json={
                "input_type": "page",
                "provenance": {"source": "browser_page", "page_url": "https://acmecorp.example/careers"},
                "consent": {"consent_granted": True},
                "primary_url": "https://acmecorp.example/careers",
                "title": "Software Intern - Acme Corp",
                "text_content": "Company: Acme Corp\nRole: Software Intern\nStipend: Rs 25,000/month\nApply at https://acmecorp.example/careers/apply",
            },
        )

    assert resp.status_code == 200
    body = resp.json()
    assert body["context_category"] == "internship_opportunity"
    assert body["claims"]["claimed_company"] == "Acme Corp"
    assert body["company_verification"]["status"] in {"CORROBORATED", "PARTIALLY_CORROBORATED"}


def test_internshala_unverified_company_and_sender_never_returns_no_known_threat(tmp_path: Path) -> None:
    """Regression: Internshala / ATS listings with unverified company & sender must never return NO_KNOWN_THREAT_DETECTED."""
    db_file = str(tmp_path / "internshala_reg.db")
    init_sqlite_schema(db_file)

    def blocked_http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            old_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        raise httpx.ConnectTimeout("Simulated HTTP timeout / bot protection")

    safe_http = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(blocked_http),
    )
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(blocked_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_svc = DomainDnsService(
        dns_adapter=_StaticDnsByHost({}),
        safe_http_client=safe_rdap,
        rdap_enabled=True,
    )
    normalizer = UrlNormalizationService()
    # Unconfigured threat intel (providers=[]), mirroring default local backend
    url_pipe = SharedUrlScanPipeline(
        normalizer=normalizer,
        threat_intel=ThreatIntelService(
            providers=[],
            cache_repo=SqliteThreatCacheRepository(db_file),
            timeout_seconds=1.0,
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(db_file),
    )
    orch = OpportunityAnalysisOrchestrator(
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
        metadata_repo=SqliteScanMetadataRepository(db_file),
    )

    # Case A: Named employer without verifiable domain + no corporate recruiter email on Internshala
    env_named = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://internshala.com/internship/detail/backend-development-internship-at-stealthnova",
        ),
        consent=ConsentMetadata(consent_granted=True),
        primary_url="https://internshala.com/internship/detail/backend-development-internship-at-stealthnova",
        title="Backend Development Internship in Work From Home at StealthNova Labs | Internshala",
        text_content=(
            "Backend Development Internship\n"
            "Company: StealthNova Labs\n"
            "Role: Backend Development Intern\n"
            "Stipend: Rs 10,000/month\n"
            "Duration: 3 Months\n"
            "Apply now on https://internshala.com/internship/detail/backend-development-internship-at-stealthnova\n"
        ),
    )
    rep_named = asyncio.run(orch.analyze_envelope(env_named))
    assert rep_named.company_verification is not None
    assert rep_named.company_verification.status == VerificationStatus.UNVERIFIED
    assert rep_named.recruiter_verification is not None
    assert rep_named.recruiter_verification.status == VerificationStatus.UNABLE_TO_VERIFY
    assert rep_named.status == RiskStatus.NEEDS_VERIFICATION
    codes = {f.signal_code for f in rep_named.findings}
    assert "OPP_UNVERIFIED_COMPANY" in codes
    assert "OPP_UNVERIFIED_RECRUITER_IDENTITY" in codes
    assert "company or recruiter details could not be confirmed" in rep_named.recommended_action.lower()

    # Case B: Missing both employer name and recruiter email on Internshala -> UNABLE_TO_VERIFY
    env_unavail = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://internshala.com/internship/detail/remote-intern",
        ),
        consent=ConsentMetadata(consent_granted=True),
        primary_url="https://internshala.com/internship/detail/remote-intern",
        title="Remote Internship | Internshala",
        text_content=(
            "Internship Opportunity\n"
            "Work from home internship for 2 months. Stipend Rs 5,000/month.\n"
            "Apply at https://internshala.com/internship/detail/remote-intern\n"
        ),
    )
    rep_unavail = asyncio.run(orch.analyze_envelope(env_unavail))
    assert rep_unavail.company_verification is not None
    assert rep_unavail.company_verification.status == VerificationStatus.UNABLE_TO_VERIFY
    assert rep_unavail.recruiter_verification is not None
    assert rep_unavail.recruiter_verification.status == VerificationStatus.UNABLE_TO_VERIFY
    assert rep_unavail.status == RiskStatus.UNABLE_TO_VERIFY
    assert "could not confirm" in rep_unavail.recommended_action.lower()

    # Case C: Standalone URL scan when TI unconfigured + safe_redirect_trace failed -> UNABLE_TO_VERIFY
    url_rep = asyncio.run(
        url_pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://internshala.com/internship/detail/remote-intern",
            )
        )
    )
    assert url_rep.status == RiskStatus.UNABLE_TO_VERIFY
