"""Stage 4.2.2 regression tests for financial claims, identity separation, referral/training classification, and Google Forms context."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.extraction.financial_extractor import FinancialClaimExtractor
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import ContextCategory, IngestionSource, InputType, RiskStatus, VerificationStatus
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, ExtractedLinkHint, SourceProvenance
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
            txt_records=["v=spf1 -all"],
        )


async def _pub_dns(_h: str, _p: int) -> list[str]:
    return ["93.184.216.34"]


def _build_pipelines(tmp_path: Path, *, malicious_urls: set[str] | None = None):
    db_path = str(tmp_path / "stage422.db")
    init_sqlite_schema(db_path)
    old_date = (datetime.now(timezone.utc) - timedelta(days=800)).isoformat()

    def _http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=b"<html><title>InternVision Official Site</title></html>",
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
    return opp_orch, email_orch


def test_intern_vision_referral_program_full_regression(tmp_path: Path) -> None:
    """Real-world regression: 'INTERN VISION REFERRAL PROGRAM' paid training & referral email."""
    opp_orch, _ = _build_pipelines(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            platform_hint="referral_program",
            page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzReferral",
            page_title="INTERN VISION REFERRAL PROGRAM - owner.personal@gmail.com - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        primary_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzReferral",
        title="INTERN VISION REFERRAL PROGRAM - owner.personal@gmail.com - Gmail",
        sender_email="thirumala@internvision.in",
        text_content=(
            "To: yashasvi.recipient@gmail.com\n"
            "Hi Yashasvi\n"
            "Refer a friend to the INTERN VISION REFERRAL PROGRAM.\n"
            "Our paid training program equips learners with industry skills.\n"
            "Total program fee is ₹3,500.\n"
            "Pay ₹2,000 at registration.\n"
            "Remaining ₹1,500 payable later.\n"
            "Earn ₹800 referral reward per successful enrolment.\n"
            "Register here: https://forms.gle/internVisionForm123"
        ),
        extracted_links=[
            ExtractedLinkHint(url="https://forms.gle/internVisionForm123", anchor_text="Register Now")
        ],
        metadata={"identity_source": "gmail_dom_sender", "sender_name": "Thirumala"},
    )

    report = asyncio.run(opp_orch.analyze_envelope(env))

    # 1. Context classification: referral program, NOT internship recruitment
    assert report.context_category == ContextCategory.REFERRAL_PROGRAM
    assert report.classification is not None
    assert report.classification.is_recruitment_related is False

    # 2. Role hallucination & Gmail account owner/recipient protection
    assert report.claims.role_title is None
    assert report.claims.sender_email == "thirumala@internvision.in"
    assert report.claims.sender_name == "Thirumala"
    assert report.claims.recruiter_name is None
    assert report.recruiter_verification is None
    for id_rec in report.claims.identity_records:
        assert id_rec.identifier != "owner.personal@gmail.com"
        assert id_rec.identifier != "yashasvi.recipient@gmail.com"

    # 3. Referral reward is NOT salary/stipend, and fees remain separate
    assert report.claims.stipend_or_salary is None
    claim_types = {fc.claim_type: fc for fc in report.claims.financial_claims}
    assert claim_types["program_fee"].amount == "₹3,500"
    assert claim_types["program_fee"].currency == "INR"
    assert claim_types["program_fee"].payment_direction == "outbound_from_user"
    assert claim_types["program_fee"].refundability == "unknown"

    assert claim_types["registration_fee"].amount == "₹2,000"
    assert claim_types["registration_fee"].condition == "at registration"

    assert claim_types["installment_schedule"].amount == "₹1,500"
    assert claim_types["installment_schedule"].payment_direction == "schedule_or_deadline"

    assert claim_types["referral_reward"].amount == "₹800"
    assert claim_types["referral_reward"].payment_direction == "conditional_reward"

    # 4. No employment scam alarm and calibrated Stage 4.2.3 verification status
    codes = {f.signal_code for f in report.findings}
    assert "OPP_REGISTRATION_OR_UPFRONT_FEE" not in codes
    assert "OPP_FREE_WEBMAIL_RECRUITER" not in codes
    assert "OPP_GENERIC_FORM_APPLICATION" not in codes
    assert report.status == RiskStatus.NEEDS_VERIFICATION
    assert report.company_verification is not None
    assert report.company_verification.status == VerificationStatus.PARTIALLY_CORROBORATED
    assert "refund policy" in report.recommended_action.lower()


def test_financial_extractor_separates_claims_never_fabricates_amounts_or_refundability() -> None:
    """Covers Cases 1, 2, 3, 12, and 13: missing amounts and unstated refundability stay None/unknown."""
    extractor = FinancialClaimExtractor()
    text = (
        "Earn ₹800 for every successful referral.\n"
        "Total program fee is ₹3,500.\n"
        "Registration fee applies upon joining.\n"
        "Refundable security deposit ₹1,000.\n"
        "Non-refundable deposit $50."
    )
    claims = extractor.extract(text)
    by_type = {c.claim_type: c for c in claims}

    assert by_type["referral_reward"].amount == "₹800"
    assert by_type["referral_reward"].payment_direction == "conditional_reward"
    assert by_type["referral_reward"].refundability == "unknown"

    assert by_type["program_fee"].amount == "₹3,500"
    assert by_type["program_fee"].refundability == "unknown"

    assert by_type["registration_fee"].amount is None
    assert by_type["registration_fee"].currency is None

    assert by_type["refundable_deposit"].amount == "₹1,000"
    assert by_type["refundable_deposit"].refundability == "refundable"

    assert by_type["non_refundable_deposit"].amount == "$50"
    assert by_type["non_refundable_deposit"].currency == "USD"
    assert by_type["non_refundable_deposit"].refundability == "non_refundable"


def test_identity_extraction_excludes_owner_and_recipient_addresses() -> None:
    """Covers Cases 4, 5, and 6: owner and recipients never become sender or recruiter."""
    svc = OpportunityExtractionService()
    clf = ContextClassifier()

    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://mail.google.com/mail/u/0/#inbox/msg123",
            page_title="Paid Training Cohort - account.owner@gmail.com - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True),
        primary_url="https://mail.google.com/mail/u/0/#inbox/msg123",
        title="Paid Training Cohort - account.owner@gmail.com - Gmail",
        text_content=(
            "To: yashasvi.student@gmail.com\n"
            "Cc: peer.recipient@yahoo.com\n"
            "From: admissions@skillacademy.example\n"
            "Our coaching bootcamp program fee is ₹4,000. Enroll now!"
        ),
    )
    classification = clf.classify(env)
    assert classification.category == ContextCategory.PAID_TRAINING_PROGRAM
    assert classification.is_recruitment_related is False

    extracted = svc.extract(env, classification=classification)
    assert extracted.claims.sender_email == "admissions@skillacademy.example"
    assert extracted.free_webmail_recruiter is False
    assert all(
        rec.identifier not in {"account.owner@gmail.com", "yashasvi.student@gmail.com", "peer.recipient@yahoo.com"}
        for rec in extracted.claims.identity_records
    )


def test_google_forms_legitimate_event_vs_fake_internship_vs_ambiguous_referral_vs_phishing(tmp_path: Path) -> None:
    """Covers Cases 7, 8, 9, 10, 11, and 14 across the full pipeline."""
    opp_orch, email_orch = _build_pipelines(tmp_path, malicious_urls={"https://evil-phish.example/steal"})

    # Case 8: Genuine internship invitation remains INTERSHIP_OPPORTUNITY + CORROBORATED
    genuine_intern = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="talent@acmecorp.example",
        reply_to_email="talent@acmecorp.example",
        title="Software Intern Opportunity - Acme Corp",
        text_content=(
            "Company: Acme Corp\nRole: Software Engineering Intern\n"
            "Stipend: ₹25,000/month\nApply at https://acmecorp.example/careers/intern"
        ),
    )
    genuine_rep = asyncio.run(email_orch.analyze_email(genuine_intern))
    assert genuine_rep.context_category == ContextCategory.EMAIL
    assert genuine_rep.classification is not None and genuine_rep.classification.is_recruitment_related is True
    assert genuine_rep.claims.stipend_or_salary == "₹25,000/month"
    assert genuine_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED

    # Case 9: Fake internship demanding upfront payment remains HIGH RISK / SUSPICIOUS
    scam_intern = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="hr.offers@gmail.com",
        title="Internship Selection Letter",
        text_content=(
            "You have been selected for our Software Engineering Internship! "
            "Pay ₹2,000 registration fee via UPI within 2 hours to receive your offer letter."
        ),
    )
    scam_rep = asyncio.run(email_orch.analyze_email(scam_intern))
    assert scam_rep.classification is not None and scam_rep.classification.is_recruitment_related is True
    assert scam_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert any(f.signal_code == "OPP_REGISTRATION_OR_UPFRONT_FEE" for f in scam_rep.findings)

    # Case 10: Google Forms event registration is NOT flagged suspicious or malicious
    event_form = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="events@community.example",
        title="Ticket Summary - Cloud Meetup",
        text_content="Event Date: May 15. Your registration is confirmed! Update dietary notes at https://forms.gle/meetup1",
    )
    event_rep = asyncio.run(opp_orch.analyze_envelope(event_form))
    assert event_rep.context_category == ContextCategory.EVENT_CONFIRMATION
    assert event_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert not any(f.signal_code == "OPP_GENERIC_FORM_APPLICATION" for f in event_rep.findings)
    assert sum(f.signal_code == "OPP_USER_CONTENT_HOSTING_LINK" for f in event_rep.findings) == 1
    assert event_rep.urls[0].destination_kind == "google_forms"
    assert event_rep.urls[0].is_user_content_hosting is True

    # Case 11: Ambiguous referral promotion lacking verifiable organizer returns UNABLE_TO_VERIFY / NEEDS_VERIFICATION
    ambig_ref = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="Refer a friend to our referral program and pay ₹999 registration fee to unlock rewards!",
    )
    ambig_rep = asyncio.run(opp_orch.analyze_envelope(ambig_ref))
    assert ambig_rep.context_category == ContextCategory.REFERRAL_PROGRAM
    assert ambig_rep.status in {RiskStatus.UNABLE_TO_VERIFY, RiskStatus.NEEDS_VERIFICATION}

    # Case 14: Phishing detection remains strict
    phish_email = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="security@acmecorp.example",
        reply_to_email="attacker@gmail.com",
        title="Account Suspended",
        text_content="Unusual sign-in detected. Verify your account and share OTP at https://evil-phish.example/steal",
    )
    phish_rep = asyncio.run(email_orch.analyze_email(phish_email))
    assert phish_rep.context_category == ContextCategory.PHISHING_EMAIL
    assert phish_rep.status == RiskStatus.KNOWN_MALICIOUS


def test_live_gmail_referral_separates_four_claims_and_outer_vs_body_author() -> None:
    """Stage 4.2.2.1: Exact live Gmail bug must map all 4 amounts & preserve outer vs body author provenance."""
    classifier = ContextClassifier()
    svc = OpportunityExtractionService()
    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(source=IngestionSource.BROWSER_PAGE, page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw"),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="johankingsley23@gmail.com",
        title="INTERN VISION REFERRAL PROGRAM",
        text_content=(
            "Thirumala reddy <thirumala@internvision.in>\n"
            "Earn ₹800 for each successful referral.\n"
            "Total program fee: ₹3,500.\n"
            "Pay ₹2,000 at registration.\n"
            "Remaining ₹1,500 payable later.\n"
            "Register at https://forms.gle/internVisionRef"
        ),
        metadata={"identity_source": "gmail_dom_sender", "account_owner_redacted": "true"},
    )
    cls = classifier.classify(env)
    extracted = svc.extract(env, classification=cls)
    claims_by_type = {fc.claim_type: fc for fc in extracted.claims.financial_claims}

    assert len(extracted.claims.financial_claims) == 4
    assert claims_by_type["referral_reward"].amount == "₹800"
    assert claims_by_type["program_fee"].amount == "₹3,500"
    assert claims_by_type["registration_fee"].amount == "₹2,000"
    assert claims_by_type["installment_schedule"].amount == "₹1,500"
    assert all(fc.amount is not None for fc in extracted.claims.financial_claims)
    assert extracted.claims.stipend_or_salary is None

    roles = {rec.role: rec for rec in extracted.claims.identity_records}
    assert "outer_sender" in roles
    assert roles["outer_sender"].identifier == "johankingsley23@gmail.com"
    assert "body_mentioned_author" in roles
    assert roles["body_mentioned_author"].identifier == "thirumala@internvision.in"
    assert roles["body_mentioned_author"].display_name == "Thirumala reddy"
    assert "recruiter" not in roles
    assert "claimed_organization" in roles
    assert roles["claimed_organization"].identifier == "internvision.in"


def test_html_split_labels_reordered_clauses_and_forwarded_author() -> None:
    """Stage 4.2.2.1: Handles split label newlines, single-line reordered clauses, nearby numbers, & forwarded headers."""
    classifier = ContextClassifier()
    svc = OpportunityExtractionService()
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="johankingsley23@gmail.com",
        title="INTERN VISION REFERRAL PROGRAM",
        text_content=(
            "---------- Forwarded message ---------\n"
            "From: Thirumala reddy <thirumala@internvision.in>\n"
            "Over 500 learners joined. Total program fee:\n₹3,500.\n"
            "Remaining ₹1,500 payable later; pay ₹2,000 at registration; "
            "earn ₹800 for every successful referral."
        ),
        metadata={"identity_source": "gmail_dom_sender"},
    )
    cls = classifier.classify(env)
    extracted = svc.extract(env, classification=cls)
    claims_by_type = {fc.claim_type: fc for fc in extracted.claims.financial_claims}

    assert set(claims_by_type.keys()) == {"program_fee", "installment_schedule", "registration_fee", "referral_reward"}
    assert claims_by_type["program_fee"].amount == "₹3,500"
    assert claims_by_type["installment_schedule"].amount == "₹1,500"
    assert claims_by_type["registration_fee"].amount == "₹2,000"
    assert claims_by_type["referral_reward"].amount == "₹800"

    roles = {rec.role: rec for rec in extracted.claims.identity_records}
    assert roles["outer_sender"].identifier == "johankingsley23@gmail.com"
    assert "forwarded_author" in roles
    assert roles["forwarded_author"].identifier == "thirumala@internvision.in"
