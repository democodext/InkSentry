"""Stage 4.2 regression tests for ContextClassifier precision, entity extraction, and false-positive prevention."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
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
    db_path = str(tmp_path / "stage42.db")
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
            content=b"<html><title>Acme Corp Careers</title></html>",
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


def test_gmail_event_booking_confirmation_page_not_misclassified_as_recruitment(tmp_path: Path) -> None:
    """Case 1: Observed real-world Gmail event booking confirmation scanned via Scan This Page."""
    opp_orch, _ = _build_pipelines(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzQZ",
            page_title="Booking Confirmation - TechSummit 2026 - user@gmail.com - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        primary_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzQZ",
        title="Booking Confirmation - TechSummit 2026 - user@gmail.com - Gmail",
        text_content=(
            "Inbox Starred Drafts user@gmail.com\n"
            "From: tickets@events.example\n"
            "Your booking confirmation is ready! Booking ID: EVT-99210.\n"
            "Congratulations, 2 seats selected at Venue: Convention Hall.\n"
            "Paid via Google Pay Rs 1,200. View ticket at https://events.example/tickets/99210"
        ),
        extracted_links=[
            ExtractedLinkHint(url="https://events.example/tickets/99210", anchor_text="View Ticket")
        ],
    )

    report = asyncio.run(opp_orch.analyze_envelope(env))

    assert report.context_category == ContextCategory.EVENT_CONFIRMATION
    assert report.classification is not None
    assert report.classification.is_recruitment_related is False
    assert report.claims.claimed_company is None
    assert report.company_verification is None
    assert report.recruiter_verification is None
    assert not any(f.signal_code == "OPP_FREE_WEBMAIL_RECRUITER" for f in report.findings)
    assert not any(f.signal_code == "OPP_SUSPICIOUS_PAYMENT_CHANNEL" for f in report.findings)
    assert report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_normal_gmail_personal_conversation_not_recruitment(tmp_path: Path) -> None:
    """Case 2: Normal personal conversation from personal Gmail address."""
    _, email_orch = _build_pipelines(tmp_path)
    env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True, consent_scope="gmail_readonly_single"),
        sender_email="alex.friend@gmail.com",
        reply_to_email="alex.friend@gmail.com",
        title="Weekend coffee catchup",
        text_content="Hey! Are we still meeting Saturday at 5pm? Let me know if you want me to book a table.",
        raw_headers="From: alex.friend@gmail.com\nAuthentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n",
    )

    report = asyncio.run(email_orch.analyze_email(env))
    assert report.context_category == ContextCategory.EMAIL
    assert report.classification is not None and report.classification.is_recruitment_related is False
    assert report.company_verification is None
    assert report.recruiter_verification is None
    assert not any(f.signal_code == "OPP_FREE_WEBMAIL_RECRUITER" for f in report.findings)
    assert report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_newsletter_and_marketing_emails_not_recruitment(tmp_path: Path) -> None:
    """Cases 3 & 4: Newsletters and marketing promos are cleanly distinguished."""
    opp_orch, _ = _build_pipelines(tmp_path)

    newsletter_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="digest@techweekly.example",
        title="Weekly Digest - Issue #48",
        text_content=(
            "Welcome to your weekly digest! You are receiving this email because you subscribed.\n"
            "Read online or view this email in your browser: https://techweekly.example/issue48\n"
            "Click here to unsubscribe or manage your preferences."
        ),
    )
    nl_rep = asyncio.run(opp_orch.analyze_envelope(newsletter_env))
    assert nl_rep.context_category == ContextCategory.NEWSLETTER
    assert nl_rep.classification is not None and nl_rep.classification.is_recruitment_related is False
    assert nl_rep.company_verification is None
    assert nl_rep.recruiter_verification is None
    assert nl_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED

    marketing_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="deals@retailshop.example",
        title="Flash Sale: 40% Off Everything",
        text_content=(
            "Limited-time offer! Get 40% off with promo code SAVE40 today.\n"
            "Shop now at https://retailshop.example/sale"
        ),
    )
    mkt_rep = asyncio.run(opp_orch.analyze_envelope(marketing_env))
    assert mkt_rep.context_category == ContextCategory.MARKETING_MESSAGE
    assert mkt_rep.classification is not None and mkt_rep.classification.is_recruitment_related is False
    assert mkt_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED


def test_genuine_and_scam_and_phishing_safeguards_remain_strict(tmp_path: Path) -> None:
    """Cases 5, 6, 7 & 8: Genuine internships, fee scams, free-webmail recruiters, and phishing remain accurate."""
    opp_orch, email_orch = _build_pipelines(tmp_path, malicious_urls={"https://evil-phish.example/login"})

    # 5. Genuine internship invitation from official company
    legit_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="talent@acmecorp.example",
        reply_to_email="talent@acmecorp.example",
        title="Software Engineering Internship - Acme Corp",
        text_content=(
            "Company: Acme Corp\nRole: Software Engineering Intern\nStipend: Rs 35,000/month\n"
            "Interview schedule: https://acmecorp.example/careers/schedule"
        ),
    )
    legit_rep = asyncio.run(email_orch.analyze_email(legit_env))
    assert legit_rep.classification is not None and legit_rep.classification.is_recruitment_related is True
    assert legit_rep.company_verification is not None and legit_rep.company_verification.status == VerificationStatus.CORROBORATED
    assert legit_rep.recruiter_verification is not None and legit_rep.recruiter_verification.status == VerificationStatus.CORROBORATED
    assert legit_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED

    # 6. Fake internship requiring registration fees
    fee_env = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="Internship offer at Acme Corp! Guaranteed selection. Pay Rs 1,500 registration fee now via UPI.",
    )
    fee_rep = asyncio.run(opp_orch.analyze_envelope(fee_env))
    assert fee_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert any(f.signal_code == "OPP_REGISTRATION_OR_UPFRONT_FEE" for f in fee_rep.findings)

    # 7. Recruitment message using a suspicious free webmail address
    webmail_rec_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="acmecorp.hr99@gmail.com",
        title="Internship Selection",
        text_content="Company: Acme Corp\nRole: Data Analyst Intern\nStipend: Rs 25,000/month. Reply to confirm joining.",
    )
    wm_rep = asyncio.run(opp_orch.analyze_envelope(webmail_rec_env))
    assert wm_rep.classification is not None and wm_rep.classification.is_recruitment_related is True
    assert any(f.signal_code == "OPP_FREE_WEBMAIL_RECRUITER" for f in wm_rep.findings)
    assert wm_rep.status == RiskStatus.NEEDS_VERIFICATION

    # 8. Phishing email impersonating a company (non-recruitment)
    phish_env = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
        consent=ConsentMetadata(consent_granted=True),
        sender_email="security@acmecorp.example",
        reply_to_email="attacker@gmail.com",
        title="Urgent: Account Suspended",
        text_content=(
            "Your account has been suspended due to unusual sign-in detected. "
            "Verify your banking account immediately or share OTP at https://evil-phish.example/login"
        ),
    )
    phish_rep = asyncio.run(email_orch.analyze_email(phish_env))
    assert phish_rep.context_category == ContextCategory.PHISHING_EMAIL
    assert phish_rep.status == RiskStatus.KNOWN_MALICIOUS
    codes = {f.signal_code for f in phish_rep.findings}
    assert "EMAIL_PHISHING_ACCOUNT_LURE" in codes
    assert "EMAIL_FROM_REPLY_TO_MISMATCH" in codes


def test_generic_website_with_email_and_unknown_ambiguous_messages(tmp_path: Path) -> None:
    """Cases 9 & 10: Generic website containing a contact Gmail, and ambiguous/empty inputs."""
    opp_orch, _ = _build_pipelines(tmp_path)

    # 9. Generic website containing an email address
    site_env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://sweetbakery.example/menu",
            page_title="Sweet Bakery - Austin",
        ),
        consent=ConsentMetadata(consent_granted=True),
        primary_url="https://sweetbakery.example/menu",
        title="Sweet Bakery - Austin",
        text_content="Fresh sourdough pastries daily 7am-6pm. For custom cakes email sweetbakery.orders@gmail.com.",
    )
    site_rep = asyncio.run(opp_orch.analyze_envelope(site_env))
    assert site_rep.context_category == ContextCategory.WEBSITE
    assert site_rep.classification is not None and site_rep.classification.is_recruitment_related is False
    assert site_rep.claims.claimed_company is None
    assert site_rep.company_verification is None
    assert site_rep.recruiter_verification is None
    assert not any(f.signal_code == "OPP_FREE_WEBMAIL_RECRUITER" for f in site_rep.findings)
    assert site_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED

    # 10a. Very short / unknown input
    short_env = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="hi",
    )
    short_rep = asyncio.run(opp_orch.analyze_envelope(short_env))
    assert short_rep.context_category == ContextCategory.UNKNOWN
    assert short_rep.status == RiskStatus.UNABLE_TO_VERIFY

    # 10b. Ambiguous general message with no URLs or recruitment signals
    ambig_env = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="Let me know once you reach home safely tonight.",
    )
    ambig_rep = asyncio.run(opp_orch.analyze_envelope(ambig_env))
    assert ambig_rep.context_category == ContextCategory.GENERAL_TEXT
    assert ambig_rep.classification is not None and ambig_rep.classification.is_recruitment_related is False
    assert ambig_rep.status == RiskStatus.UNABLE_TO_VERIFY


def test_context_aware_recommendations_and_real_gmail_booking_variants(tmp_path: Path) -> None:
    """Stage 4.2.1: Recommended actions match context and real Gmail booking formats classify cleanly."""
    opp_orch, email_orch = _build_pipelines(tmp_path)

    # Real-world Gmail booking confirmation with Gmail UI chrome before ticket text
    gmail_chrome = "Compose Inbox Starred Snoozed Sent Drafts More Search mail Labels " * 25
    real_booking_env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://mail.google.com/mail/u/0/#inbox/KtbxLw",
            page_title="Your tickets are confirmed - user@gmail.com - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        primary_url="https://mail.google.com/mail/u/0/#inbox/KtbxLw",
        title="Your tickets are confirmed - user@gmail.com - Gmail",
        text_content=(
            f"{gmail_chrome}\n"
            "Thank you for booking with CityEvents!\n"
            "Your ticket is confirmed. Confirmation Code: CE-88412.\n"
            "Event Date: June 20, 2026 | Doors open: 6:00 PM.\n"
            "Download your e-ticket at https://cityevents.example/ticket/CE88412"
        ),
    )
    booking_rep = asyncio.run(opp_orch.analyze_envelope(real_booking_env))
    assert booking_rep.context_category == ContextCategory.EVENT_CONFIRMATION
    assert booking_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert "organizer" in booking_rep.recommended_action.lower()
    assert "internship" not in booking_rep.recommended_action.lower()
    assert "fee" not in booking_rep.recommended_action.lower()
    assert "recruiter" not in booking_rep.recommended_action.lower()

    # Newsletter & marketing recommendations omit recruitment advice
    nl_rep = asyncio.run(
        opp_orch.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.EMAIL,
                provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
                consent=ConsentMetadata(consent_granted=True),
                sender_email="digest@weekly.example",
                title="Weekly Digest - Issue #12",
                text_content="Monthly newsletter update. Unsubscribe anytime at https://weekly.example/unsub",
            )
        )
    )
    assert nl_rep.context_category == ContextCategory.NEWSLETTER
    assert "internship" not in nl_rep.recommended_action.lower()
    assert "fee" not in nl_rep.recommended_action.lower()

    # Normal personal email advice is email-relevant and non-recruitment
    personal_rep = asyncio.run(
        email_orch.analyze_email(
            ContentEnvelope(
                input_type=InputType.EMAIL,
                provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
                consent=ConsentMetadata(consent_granted=True),
                sender_email="friend@gmail.com",
                title="Dinner plans",
                text_content="See you at 7pm tonight near the station!",
            )
        )
    )
    assert personal_rep.context_category == ContextCategory.EMAIL
    assert "internship" not in personal_rep.recommended_action.lower()

    # Genuine recruitment retains company-domain and upfront-fee warnings
    legit_intern = asyncio.run(
        email_orch.analyze_email(
            ContentEnvelope(
                input_type=InputType.EMAIL,
                provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
                consent=ConsentMetadata(consent_granted=True),
                sender_email="talent@acmecorp.example",
                reply_to_email="talent@acmecorp.example",
                title="Software Engineering Intern - Acme Corp",
                text_content=(
                    "Company: Acme Corp\nRole: Software Engineering Intern\n"
                    "Stipend: Rs 30,000/month. Apply at https://acmecorp.example/careers/intern"
                ),
            )
        )
    )
    assert legit_intern.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert "official company domains" in legit_intern.recommended_action.lower()
    assert "upfront internship or recruitment fees" in legit_intern.recommended_action.lower()

    # Phishing email gives account-security guidance instead of recruitment fee advice
    phish_only = asyncio.run(
        email_orch.analyze_email(
            ContentEnvelope(
                input_type=InputType.EMAIL,
                provenance=SourceProvenance(source=IngestionSource.GMAIL_OAUTH),
                consent=ConsentMetadata(consent_granted=True),
                sender_email="alerts@bank-support.example",
                title="Security Alert",
                text_content="Unusual sign-in detected. Verify your banking account immediately at https://bank-support.example/verify",
            )
        )
    )
    assert phish_only.context_category == ContextCategory.PHISHING_EMAIL
    assert phish_only.status in {RiskStatus.NEEDS_VERIFICATION, RiskStatus.HIGH_RISK_SUSPICIOUS}
    assert "official" in phish_only.recommended_action.lower()
    assert "internship" not in phish_only.recommended_action.lower()

    # Realistic Gmail DOM-extracted confirmation ([role=main] spacing + block boundaries)
    realistic_gmail_env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            platform_hint="event_confirmation",
            page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
            page_title="Ticket Summary - Music Fest - [REDACTED] - Gmail",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        primary_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
        title="Ticket Summary - Music Fest - [REDACTED] - Gmail",
        text_content=(
            "Booking\nSummary\n\n"
            "Your ticket is confirmed\n"
            "Ticket # EVT-4410\n"
            "Event Date July 12, 2026\n"
            "View Ticket https://events.example/pass/4410"
        ),
        extracted_links=[
            ExtractedLinkHint(url="https://events.example/pass/4410", anchor_text="View Ticket")
        ],
    )
    realistic_rep = asyncio.run(opp_orch.analyze_envelope(realistic_gmail_env))
    assert realistic_rep.context_category == ContextCategory.EVENT_CONFIRMATION
    assert realistic_rep.classification is not None and realistic_rep.classification.is_recruitment_related is False
    assert realistic_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
    assert realistic_rep.findings == []
    assert realistic_rep.company_verification is None
    assert realistic_rep.recruiter_verification is None
    assert "organizer" in realistic_rep.recommended_action.lower()


