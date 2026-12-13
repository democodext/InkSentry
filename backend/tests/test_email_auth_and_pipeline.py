"""Tests for EmailAuthenticationService and EmailAnalysisOrchestrator."""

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
from app.dependencies import get_email_orchestrator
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
from app.schemas.responses import EmailAttachmentMetaDTO
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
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
