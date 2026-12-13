"""Tests for EmailAuthenticationService and EmailAnalysisOrchestrator."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from time import perf_counter

import httpx
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.dependencies import get_email_orchestrator
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.orchestrators import email_pipeline as email_pipeline_module
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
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
)
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance
from app.schemas.responses import (
    EmailAttachmentMetaDTO,
    EmailAuthSummaryDTO,
    FindingDTO,
    RiskReportResponse,
)
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthAnalysisResult, EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteThreatCacheRepository


class _FakeDns:
    def __init__(self, mapping: dict[str, DnsRecordsSnapshot] | None = None) -> None:
        self._mapping = mapping or {}

    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        if hostname in self._mapping:
            return self._mapping[hostname]
        if hostname.startswith("_dmarc."):
            return DnsRecordsSnapshot(txt_records=["v=DMARC1; p=reject"])
        return DnsRecordsSnapshot(
            a_records=["93.184.216.34"],
            mx_records=["mx.acmecorp.example"],
            txt_records=["v=spf1 include:_spf.acmecorp.example -all"],
        )


def test_email_auth_parses_spf_dkim_dmarc_pass_fail_and_missing_headers() -> None:
    svc = EmailAuthenticationService(dns_adapter=_FakeDns())

    pass_res = asyncio.run(
        svc.analyze(
            sender_email="talent@acmecorp.example",
            reply_to_email="talent@acmecorp.example",
            raw_headers=(
                "From: talent@acmecorp.example\n"
                "Authentication-Results: mx.example; spf=pass; dkim=pass header.d=acmecorp.example; dmarc=pass\n"
                "DKIM-Signature: v=1; a=rsa-sha256; d=acmecorp.example; s=sel1;\n"
            ),
        )
    )
    assert pass_res.summary.spf_header_result == "pass"
    assert pass_res.summary.dkim_header_result == "pass"
    assert pass_res.summary.dmarc_header_result == "pass"
    assert pass_res.summary.dns_spf_policy_present is True
    assert pass_res.summary.dns_dmarc_policy == "reject"
    assert any("does not prove" in lim.lower() for lim in pass_res.limitations)

    fail_res = asyncio.run(
        svc.analyze(
            sender_email="hr@acmecorp.example",
            reply_to_email="scam@gmail.com",
            raw_headers=(
                "From: hr@acmecorp.example\n"
                "Reply-To: scam@gmail.com\n"
                "Return-Path: bounce@evil-mailer.example\n"
                "Authentication-Results: mx.example; spf=fail; dkim=fail; dmarc=fail\n"
            ),
            attachments=[EmailAttachmentMetaDTO(filename="offer_form.exe", size_bytes=1024)],
        )
    )
    codes = {f.signal_code for f in fail_res.findings}
    assert "EMAIL_AUTH_SPF_FAIL" in codes
    assert "EMAIL_AUTH_DKIM_FAIL" in codes
    assert "EMAIL_AUTH_DMARC_FAIL" in codes
    assert "EMAIL_FROM_REPLY_TO_MISMATCH" in codes
    assert "EMAIL_RETURN_PATH_MISMATCH" in codes
    assert "EMAIL_SUSPICIOUS_ATTACHMENT_TYPE" in codes

    missing_res = asyncio.run(
        svc.analyze(
            sender_email=None,
            reply_to_email=None,
            raw_headers=None,
        )
    )
    assert missing_res.summary.spf_header_result == "unavailable"
    assert missing_res.summary.dkim_header_result == "unavailable"
    assert missing_res.summary.dmarc_header_result == "unavailable"


def test_spf_dmarc_dns_results_match_serial_resolver_and_run_concurrently() -> None:
    class SlowDns:
        def __init__(self, *, serialize: bool) -> None:
            self._serialize = serialize
            self._lock = asyncio.Lock()

        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            async def resolve() -> DnsRecordsSnapshot:
                await asyncio.sleep(0.08)
                if hostname.startswith("_dmarc."):
                    return DnsRecordsSnapshot(txt_records=["v=DMARC1; p=reject"])
                return DnsRecordsSnapshot(txt_records=["v=spf1 -all"])

            if self._serialize:
                async with self._lock:
                    return await resolve()
            return await resolve()

    async def analyze_with_timing(resolver: SlowDns):
        started = perf_counter()
        result = await EmailAuthenticationService(dns_adapter=resolver).analyze(
            sender_email="talent@acmecorp.example",
            reply_to_email="talent@acmecorp.example",
            raw_headers=None,
        )
        return result, perf_counter() - started

    async def run() -> None:
        sequential_result, sequential_duration = await analyze_with_timing(
            SlowDns(serialize=True)
        )
        concurrent_result, concurrent_duration = await analyze_with_timing(
            SlowDns(serialize=False)
        )

        assert concurrent_result.summary == sequential_result.summary
        assert [f.signal_code for f in concurrent_result.findings] == [
            f.signal_code for f in sequential_result.findings
        ]
        assert concurrent_result.checks_performed == sequential_result.checks_performed
        assert concurrent_result.checks_not_performed == sequential_result.checks_not_performed
        assert concurrent_result.limitations == sequential_result.limitations
        assert concurrent_result.summary.dns_spf_policy_present is True
        assert concurrent_result.summary.dns_dmarc_policy == "reject"
        assert concurrent_duration < sequential_duration * 0.8

    asyncio.run(run())


def test_email_pipeline_parallel_stages_match_sequential_result_and_keep_timing(
    monkeypatch,
    caplog,
) -> None:
    async def sequential_gather(*awaitables):
        results = []
        for awaitable in awaitables:
            results.append(await awaitable)
        return tuple(results)

    def finding(signal_code: str, source_type: SourceType, group: str) -> FindingDTO:
        return FindingDTO(
            signal_code=signal_code,
            title=signal_code.replace("_", " ").title(),
            description="Synthetic test evidence.",
            severity=Severity.LOW,
            evidence_strength=EvidenceStrength.WEAK,
            source_type=source_type,
            source_reference=signal_code,
            correlation_group=group,
        )

    base_report = RiskReportResponse(
        input_type=InputType.EMAIL,
        status=RiskStatus.NO_KNOWN_THREAT_DETECTED,
        summary="Opportunity report.",
        recommended_action="Review the evidence.",
        findings=[
            finding(
                "BASE_TEST_SIGNAL",
                SourceType.DETERMINISTIC_RULE,
                "base_test_group",
            )
        ],
        checks_performed=["opportunity_check"],
    )
    auth_result = EmailAuthAnalysisResult(
        summary=EmailAuthSummaryDTO(from_domain="acmecorp.example"),
        findings=[
            finding(
                "AUTH_TEST_SIGNAL",
                SourceType.EMAIL_AUTH,
                "auth_test_group",
            )
        ],
        checks_performed=["email_authentication_results_header"],
    )

    class SlowEmailAuth:
        async def analyze(self, **_kwargs) -> EmailAuthAnalysisResult:
            await asyncio.sleep(0.08)
            return auth_result

    class SlowOpportunity:
        async def analyze_envelope(self, _envelope: ContentEnvelope) -> RiskReportResponse:
            await asyncio.sleep(0.08)
            return base_report

    orchestrator = EmailAnalysisOrchestrator(
        email_auth_service=SlowEmailAuth(),
        opportunity_orchestrator=SlowOpportunity(),
        risk_policy=RiskPolicyEngine(),
    )
    envelope = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        title="Synthetic subject",
        text_content="Synthetic body.",
        sender_email="talent@acmecorp.example",
    )

    async def analyze_with_timing():
        started = perf_counter()
        report = await orchestrator.analyze_email(envelope)
        return report, perf_counter() - started

    caplog.set_level("INFO", logger="inksentry.pipeline_timing")
    with monkeypatch.context() as patch:
        patch.setattr(email_pipeline_module.asyncio, "gather", sequential_gather)
        sequential_report, sequential_duration = asyncio.run(analyze_with_timing())

    concurrent_report, concurrent_duration = asyncio.run(analyze_with_timing())

    assert sequential_report.model_dump(exclude={"checked_at"}) == concurrent_report.model_dump(
        exclude={"checked_at"}
    )
    assert [finding.signal_code for finding in concurrent_report.findings] == [
        "BASE_TEST_SIGNAL",
        "AUTH_TEST_SIGNAL",
    ]
    assert concurrent_duration < sequential_duration * 0.8

    timing_records = [
        record
        for record in caplog.records
        if record.name == "inksentry.pipeline_timing"
        and getattr(record, "pipeline_type", None) == "email"
    ]
    assert len(timing_records) == 2
    expected_stages = {"email.authentication", "email.opportunity_pipeline"}
    assert all(
        expected_stages <= set(record.stage_durations_ms)
        for record in timing_records
    )


def test_email_analyze_endpoint_legitimate_vs_fake_recruitment_and_phishing(tmp_path: Path) -> None:
    db_path = str(tmp_path / "email_pipe.db")
    init_sqlite_schema(db_path)
    old_date = (datetime.now(timezone.utc) - timedelta(days=600)).isoformat()

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>Acme Corp Careers</title></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_adapter = _FakeDns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_rdap, rdap_enabled=True)
    norm = UrlNormalizationService()
    malicious_url = "https://phish-login.example/steal"

    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter(malicious_urls={malicious_url})],
            cache_repo=SqliteThreatCacheRepository(db_path),
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
    )
    opp_orch = OpportunityAnalysisOrchestrator(
        classifier=ContextClassifier(),
        extractor=OpportunityExtractionService(),
        signal_engine=OpportunitySignalEngine(),
        company_verifier=CompanyVerificationService(normalizer=norm, domain_dns=dns_svc, safe_http_client=safe_http),
        recruiter_verifier=RecruiterVerificationService(normalizer=norm, domain_dns=dns_svc),
        url_pipeline=url_pipe,
        risk_policy=RiskPolicyEngine(),
        ai_adapter=NullDeterministicAIAdapter(),
    )
    email_orch = EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(dns_adapter=dns_adapter),
        opportunity_orchestrator=opp_orch,
        risk_policy=RiskPolicyEngine(),
    )

    app = create_app(Settings(env="test", sqlite_path=db_path))
    app.dependency_overrides[get_email_orchestrator] = lambda: email_orch

    with TestClient(app) as client:
        legit = client.post(
            "/api/v1/analyze/email",
            json={
                "sender_email": "talent@acmecorp.example",
                "reply_to_email": "talent@acmecorp.example",
                "subject": "Interview Schedule - Software Intern at Acme Corp",
                "body_text": "Company: Acme Corp\nRole: Software Intern\nYour technical interview is scheduled via https://acmecorp.example/careers/interview",
                "raw_headers": "From: talent@acmecorp.example\nAuthentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n",
            },
        )
        assert legit.status_code == 200
        assert legit.json()["status"] == RiskStatus.NO_KNOWN_THREAT_DETECTED.value

        # Even if SPF/DKIM/DMARC pass, a fake recruitment fee email MUST still be flagged HIGH RISK
        scam = client.post(
            "/api/v1/analyze/email",
            json={
                "sender_email": "hr@acmecorp.example",
                "reply_to_email": "scam@gmail.com",
                "subject": "Guaranteed Internship Offer",
                "body_text": "Congratulations! Guaranteed selection at Acme Corp. Pay Rs 1,999 registration fee within 2 hours.",
                "raw_headers": "From: hr@acmecorp.example\nReply-To: scam@gmail.com\nAuthentication-Results: mx.example; spf=pass; dkim=pass; dmarc=pass\n",
            },
        )
        assert scam.status_code == 200
        assert scam.json()["status"] == RiskStatus.HIGH_RISK_SUSPICIOUS.value

        phish = client.post(
            "/api/v1/analyze/email",
            json={
                "sender_email": "security@acmecorp.example",
                "subject": "Verify Internship Account",
                "body_text": f"Click {malicious_url} to verify credentials.",
            },
        )
        assert phish.status_code == 200
        assert phish.json()["status"] == RiskStatus.KNOWN_MALICIOUS.value
