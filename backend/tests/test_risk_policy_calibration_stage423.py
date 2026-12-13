"""Stage 4.2.3 regression tests: Risk Policy calibration, verification axes, and user assertions."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path
from uuid import uuid4

import httpx
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import CoverageTelemetry, RiskPolicyEngine
from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    IngestionSource,
    InputType,
    RiskStatus,
    Severity,
    SourceType,
    VerificationStatus,
)
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.schemas.responses import FindingDTO
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository


class _StaticDns:
    async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
        if hostname.startswith("_dmarc."):
            return DnsRecordsSnapshot(txt_records=["v=DMARC1; p=reject"])
        return DnsRecordsSnapshot(
            a_records=["93.184.216.34"],
            mx_records=[f"mx.{hostname}"],
            txt_records=[f"v=spf1 include:_spf.{hostname} -all"],
        )


async def _pub_dns(_h: str, _p: int) -> list[str]:
    return ["93.184.216.34"]


def _build_stack(
    tmp_path: Path,
    *,
    malicious_urls: set[str] | None = None,
    careers_ok_hosts: set[str] | None = None,
):
    db_path = str(tmp_path / "stage423.db")
    init_sqlite_schema(db_path)
    old_date = (datetime.now(timezone.utc) - timedelta(days=900)).isoformat()
    careers_hosts = careers_ok_hosts or {"acmecorp.example", "skillacademy.example", "partnerhub.example"}

    def _http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        if req.url.path in {"/careers", "/jobs"} and req.url.host not in careers_hosts:
            return httpx.Response(404, headers={"Content-Type": "text/html"}, content=b"<html>Not found</html>")
        title_map = {
            "skillacademy.example": "SkillAcademy Official Training",
            "partnerhub.example": "PartnerHub Official Site",
            "acmecorp.example": "Acme Corp Official Careers",
            "internvision.in": "InternVision Site",
            "partialorg.example": "PartialOrg Portal",
        }
        title = title_map.get(req.url.host, "Official Organization")
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=f"<html><title>{title}</title></html>".encode("utf-8"),
        )

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub_dns), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub_dns),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_adapter = _StaticDns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_rdap, rdap_enabled=True)
    norm = UrlNormalizationService()

    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter(malicious_urls=malicious_urls or set())],
            cache_repo=SqliteThreatCacheRepository(db_path),
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(db_path),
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
        metadata_repo=SqliteScanMetadataRepository(db_path),
    )
    email_orch = EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(dns_adapter=dns_adapter),
        opportunity_orchestrator=opp_orch,
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(db_path),
    )
    return opp_orch, email_orch, url_pipe


def test_case1_legitimate_paid_training_transparent_organizer_no_threat(tmp_path: Path) -> None:
    """Case 1: Transparent corporate organizer + written refundability + named beneficiary + official portal."""
    _, email_orch, _ = _build_stack(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="admissions@skillacademy.example",
        reply_to_email="admissions@skillacademy.example",
        raw_headers=(
            "From: admissions@skillacademy.example\n"
            "Authentication-Results: mx.google.com; spf=pass; dkim=pass header.d=skillacademy.example; dmarc=pass\n"
        ),
        title="Python Systems Bootcamp - SkillAcademy",
        text_content=(
            "Welcome to our paid training course at SkillAcademy.\n"
            "Total course fee is ₹4,000, payable to SkillAcademy Pvt Ltd, 100% refundable within 7 days.\n"
            "Enroll directly on our official portal: https://skillacademy.example/enroll"
        ),
    )
    report = asyncio.run(email_orch.analyze_email(env))
    assert report.context_category == ContextCategory.PAID_TRAINING_PROGRAM
    assert report.company_verification is not None
    assert report.company_verification.status == VerificationStatus.CORROBORATED
    bd = report.company_verification.verification_breakdown
    assert bd is not None
    assert bd.domain_exists == "verified"
    assert bd.organization_identity_corroborated == "verified"
    assert bd.sender_domain_authenticated == "verified"
    assert bd.message_sender_authorized == "verified"
    assert bd.specific_program_verified == "verified"
    assert bd.payment_beneficiary_verified == "verified"
    assert report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_case2_paid_training_unverified_organizer_needs_verification_not_high_risk(tmp_path: Path) -> None:
    """Case 2: Paid training with unverified organizer/beneficiary -> NEEDS VERIFICATION (not HIGH RISK)."""
    opp_orch, _, _ = _build_stack(tmp_path, careers_ok_hosts=set())
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="admissions@partialorg.example",
        title="Cloud Architecture Training Bootcamp",
        text_content=(
            "Join our paid training program.\n"
            "Total program fee is ₹3,500.\n"
            "Register at https://partialorg.example/workshop"
        ),
    )
    report = asyncio.run(opp_orch.analyze_envelope(env))
    assert report.context_category == ContextCategory.PAID_TRAINING_PROGRAM
    assert report.status == RiskStatus.NEEDS_VERIFICATION
    codes = {f.signal_code for f in report.findings}
    assert "PROGRAM_FEE_DISCLOSURE" in codes


def test_case3_and_case4_fake_vs_genuine_internship_safeguards(tmp_path: Path) -> None:
    """Cases 3 & 4: Fake internship with upfront fee -> HIGH RISK; genuine internship -> NO KNOWN THREAT."""
    opp_orch, _, _ = _build_stack(tmp_path)

    fake_env = ContentEnvelope(
        input_type=InputType.INTERNSHIP_OPPORTUNITY,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="hr.team@gmail.com",
        title="Backend Internship Offer",
        text_content=(
            "You are selected for Software Engineering Intern at Acme Corp!\n"
            "Pay ₹2,000 registration fee within 2 hours to confirm your offer."
        ),
    )
    fake_rep = asyncio.run(opp_orch.analyze_envelope(fake_env))
    assert fake_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert any(f.signal_code == "OPP_REGISTRATION_OR_UPFRONT_FEE" for f in fake_rep.findings)

    genuine_env = ContentEnvelope(
        input_type=InputType.INTERNSHIP_OPPORTUNITY,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="talent@acmecorp.example",
        title="Software Engineering Intern - Acme Corp",
        text_content=(
            "Company: Acme Corp\nRole: Software Engineering Intern\n"
            "Stipend: ₹25,000/month\nApply at https://acmecorp.example/careers"
        ),
    )
    genuine_rep = asyncio.run(opp_orch.analyze_envelope(genuine_env))
    assert genuine_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_case5_legitimate_referral_program_with_written_terms(tmp_path: Path) -> None:
    """Case 5: Referral program with corroborated organizer, transparent written terms, and official URL."""
    _, email_orch, _ = _build_stack(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="rewards@partnerhub.example",
        reply_to_email="rewards@partnerhub.example",
        raw_headers=(
            "From: rewards@partnerhub.example\n"
            "Authentication-Results: mx.google.com; spf=pass; dkim=pass header.d=partnerhub.example; dmarc=pass\n"
        ),
        title="PartnerHub Referral Program Terms",
        text_content=(
            "Refer a friend to the PartnerHub referral program and earn ₹500 per successful referral.\n"
            "See written program terms on https://partnerhub.example/terms"
        ),
    )
    report = asyncio.run(email_orch.analyze_email(env))
    assert report.context_category == ContextCategory.REFERRAL_PROGRAM
    assert report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_case6_user_reported_suspected_fraudulent_intern_vision_fixture(tmp_path: Path) -> None:
    """Case 6: User-reported suspected fraudulent 'INTERN VISION REFERRAL PROGRAM' fixture.

    Labelled explicitly as user-reported suspected fraudulent; deterministic engine must NOT
    classify as NO KNOWN THREAT DETECTED or assume KNOWN MALICIOUS without threat-intel match.
    """
    opp_orch, _, _ = _build_stack(tmp_path, careers_ok_hosts=set())
    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            platform_hint="referral_program",
            page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
            page_title="INTERN VISION REFERRAL PROGRAM - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        primary_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
        title="INTERN VISION REFERRAL PROGRAM",
        sender_email="johankingsley23@gmail.com",
        text_content=(
            "Thirumala reddy <thirumala@internvision.in>\n"
            "Earn ₹800 for each successful referral.\n"
            "Total program fee: ₹3,500.\n"
            "Pay ₹2,000 at registration.\n"
            "Remaining ₹1,500 payable later.\n"
            "Register at https://forms.gle/internVisionRef"
        ),
        extracted_links=[
            ExtractedLinkHint(url="https://forms.gle/internVisionRef", anchor_text="Register")
        ],
        metadata={"identity_source": "gmail_dom_sender", "user_fixture_label": "user-reported suspected fraudulent"},
    )
    report = asyncio.run(opp_orch.analyze_envelope(env))

    assert report.company_verification is not None
    assert report.company_verification.status == VerificationStatus.PARTIALLY_CORROBORATED
    bd = report.company_verification.verification_breakdown
    assert bd is not None
    assert bd.domain_exists == "verified"
    assert bd.organization_identity_corroborated == "unverified"
    assert bd.message_sender_authorized == "unverified"
    assert bd.specific_program_verified == "unverified"
    assert bd.payment_beneficiary_verified == "unverified"
    assert any("PARTIALLY_CORROBORATED" in lim for lim in report.confidence_limitations)

    assert report.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert report.status != RiskStatus.KNOWN_MALICIOUS
    codes = {f.signal_code for f in report.findings}
    assert "PROGRAM_FEE_DISCLOSURE" in codes
    assert "EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM" in codes
    assert all(rec.role != "recruiter" for rec in report.claims.identity_records)


def test_case7_case8_case9_case10_calibration_matrix(tmp_path: Path) -> None:
    """Cases 7, 8, 9, 10: Personal sender, partially corroborated domain auth, unverified payee, and phishing."""
    opp_orch, email_orch, _ = _build_stack(
        tmp_path,
        malicious_urls={"https://evil-phish.example/login"},
        careers_ok_hosts={"acmecorp.example"},
    )

    # Case 7: Personal Gmail sender claiming corporate affiliation (no upfront fee) -> NEEDS VERIFICATION
    personal_claim = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.BROWSER_PAGE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="sender.personal@gmail.com",
        title="Official Corporate Portal Notice",
        text_content=(
            "---------- Forwarded message ---------\n"
            "From: Finance Team <billing@partialorg.example>\n"
            "Please review your organization directory settings with PartialOrg."
        ),
        metadata={"identity_source": "gmail_dom_sender"},
    )
    rep7 = asyncio.run(opp_orch.analyze_envelope(personal_claim))
    assert rep7.status == RiskStatus.NEEDS_VERIFICATION
    assert any(f.signal_code == "EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM" for f in rep7.findings)

    # Case 8: Corporate domain exists (PARTIALLY_CORROBORATED) but message authorization unverified -> NEEDS VERIFICATION
    partial_domain_msg = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="alerts@partialorg.example",
        title="Training Program Workshop Schedule - PartialOrg",
        text_content="Explore our training program workshop schedule at https://forms.gle/cohortSchedule",
    )
    rep8 = asyncio.run(opp_orch.analyze_envelope(partial_domain_msg))
    assert rep8.company_verification is not None
    assert rep8.company_verification.status == VerificationStatus.PARTIALLY_CORROBORATED
    assert rep8.status == RiskStatus.NEEDS_VERIFICATION
    assert any(f.signal_code == "MSG_SENDER_AUTHORIZATION_UNVERIFIED" for f in rep8.findings)

    # Case 9: Unverified payment beneficiary -> NEEDS VERIFICATION
    unverified_payee = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="fees@partialorg.example",
        title="Training Bootcamp Registration",
        text_content="Total program fee is ₹2,500. Pay ₹1,000 at registration.",
    )
    rep9 = asyncio.run(opp_orch.analyze_envelope(unverified_payee))
    assert rep9.status == RiskStatus.NEEDS_VERIFICATION
    assert any(f.signal_code == "PROGRAM_FEE_DISCLOSURE" for f in rep9.findings)

    # Case 10: Phishing message with malicious URL -> KNOWN MALICIOUS
    phishing_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="security@acmecorp.example",
        reply_to_email="attacker@gmail.com",
        title="Urgent Account Suspension",
        text_content="Verify your password immediately at https://evil-phish.example/login",
    )
    rep10 = asyncio.run(email_orch.analyze_email(phishing_env))
    assert rep10.status == RiskStatus.KNOWN_MALICIOUS


def test_case11_correlated_signals_never_double_counted() -> None:
    """Case 11: Multiple Moderate findings inside one correlation_group stay NEEDS VERIFICATION."""
    now = datetime.now(timezone.utc)
    policy = RiskPolicyEngine()
    findings = [
        FindingDTO(
            signal_code="PROGRAM_FEE_DISCLOSURE",
            title="Fee disclosure 1",
            description="Program fee lacks beneficiary",
            severity=Severity.MEDIUM,
            evidence_strength=EvidenceStrength.MODERATE,
            source_type=SourceType.DETERMINISTIC_RULE,
            source_reference="Rule:PRG_1",
            observed_at=now,
            checked_at=now,
            correlation_group="program_fee_disclosure",
        ),
        FindingDTO(
            signal_code="PROGRAM_FEE_REFUND_GAP",
            title="Fee disclosure 2",
            description="Refund terms missing",
            severity=Severity.MEDIUM,
            evidence_strength=EvidenceStrength.MODERATE,
            source_type=SourceType.DETERMINISTIC_RULE,
            source_reference="Rule:PRG_2",
            observed_at=now,
            checked_at=now,
            correlation_group="program_fee_disclosure",
        ),
    ]
    eval_res = policy.evaluate(
        findings=findings,
        coverage=CoverageTelemetry(checks_performed=["program_financial_rules"]),
    )
    assert len(eval_res.deduplicated_findings) == 1
    assert eval_res.status == RiskStatus.NEEDS_VERIFICATION


def test_user_reported_assertion_isolated_and_does_not_mark_known_malicious(tmp_path: Path) -> None:
    """Section 5: User assertions are PII-scrubbed, stored separately, and never turn a target into KNOWN MALICIOUS."""
    db_file = tmp_path / "feedback_stage423.db"
    init_sqlite_schema(str(db_file))
    settings = Settings(env="test", sqlite_path=str(db_file))
    app = create_app(settings)
    scan_id = str(uuid4())

    with TestClient(app) as client:
        post_resp = client.post(
            "/api/v1/reports/feedback",
            json={
                "scan_id": scan_id,
                "verdict": "confirmed_fraudulent",
                "context_category": "referral_program",
                "note": "Reported by victim@example.com after losing fee via +919876543210",
            },
        )
        assert post_resp.status_code == 200
        body = post_resp.json()
        assert body["verdict"] == "confirmed_fraudulent"
        assert body["source_type"] == "user_assertion"
        assert body["is_independently_verified"] is False
        assert "victim@example.com" not in (body["note"] or "")
        assert "not independently verified" in body["disclaimer"].lower()

        get_resp = client.get(f"/api/v1/reports/{scan_id}/feedback")
        assert get_resp.status_code == 200
        items = get_resp.json()
        assert len(items) == 1
        assert items[0]["verdict"] == "confirmed_fraudulent"
        assert items[0]["is_independently_verified"] is False

    # Verify ThreatCacheRepository stays empty (user report never poisons ThreatIntel -> KNOWN MALICIOUS)
    cache_repo = SqliteThreatCacheRepository(str(db_file))
    assert asyncio.run(cache_repo.get_valid("internvision.in")) is None
