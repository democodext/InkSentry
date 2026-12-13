"""Stage 4.2.3.1 regression tests: financial deduplication, example exclusion, and attribution."""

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
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import ContextCategory, IngestionSource, InputType, RiskStatus
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository


def test_case1_case2_case7_referral_and_program_fee_dedup_and_attribution() -> None:
    """Cases 1, 2, 7: Repeated referral rewards and program fees collapse cleanly; 'pays you' never becomes program_fee."""
    extractor = FinancialClaimExtractor()
    text = (
        "INTERN VISION REFERRAL PROGRAM\n"
        "Refer a friend to join our cohort. When they enroll, Intern Vision pays you ₹800.\n"
        "You can earn ₹800 for every successful referral!\n"
        "The total program fee is ₹3,500.\n"
        "This ₹3,500 total program fee covers mentorship and live sessions.\n"
    )
    primary, examples = extractor.extract_partitioned(text)
    assert len(examples) == 0
    assert len(primary) == 2

    by_type = {c.claim_type: c for c in primary}
    assert set(by_type.keys()) == {"referral_reward", "program_fee"}
    assert by_type["referral_reward"].amount == "₹800"
    assert by_type["referral_reward"].payment_direction == "conditional_reward"
    assert by_type["referral_reward"].claim_scope == "primary_message"
    assert by_type["referral_reward"].source_sentence is not None
    assert by_type["program_fee"].amount == "₹3,500"
    assert "salary" not in by_type and "internship_stipend" not in by_type


def test_case3_case4_same_paragraph_installment_and_example_section_exclusion() -> None:
    """Cases 3 & 4: Registration + working-days installment stay distinct, and Example section amounts stay isolated."""
    extractor = FinancialClaimExtractor()
    text = (
        "INTERN VISION REFERRAL PROGRAM\n"
        "When your friend pays the program fee, Intern Vision pays you ₹800.\n"
        "Total program fee: ₹3,500.\n"
        "Pay ₹2,000 at registration, and pay the remaining ₹1,500 within 3–5 working days of the first payment.\n\n"
        "Example:\n"
        "- First payment on registration: ₹2,000\n"
        "- Remaining ₹1,500 within 3–5 working days of the first payment\n"
        "- Intern Vision pays you ₹800 referral reward\n"
    )
    primary, examples = extractor.extract_partitioned(text)

    assert len(primary) == 4
    by_type = {c.claim_type: c for c in primary}
    assert by_type["referral_reward"].amount == "₹800"
    assert by_type["program_fee"].amount == "₹3,500"
    assert by_type["registration_fee"].amount == "₹2,000"
    assert by_type["installment_schedule"].amount == "₹1,500"
    assert by_type["installment_schedule"].condition is not None
    assert "3" in by_type["installment_schedule"].condition
    assert all(c.claim_scope == "primary_message" for c in primary)

    assert len(examples) == 3
    assert all(ic.claim_scope == "illustrative_example" for ic in examples)
    assert all(ic.source_sentence is not None for ic in examples)


def test_case5_and_case6_same_amount_distinct_purposes_and_multiple_installments() -> None:
    """Cases 5 & 6: Distinct payment purposes or distinct installment milestones are NOT merged even when amounts match."""
    extractor = FinancialClaimExtractor()
    text = (
        "Registration fee: ₹1,000 at enrollment.\n"
        "Refundable security deposit: ₹1,000.\n"
        "1st installment ₹1,500 within 5 days of enrollment.\n"
        "2nd installment ₹1,500 after 30 days of training.\n"
    )
    primary = extractor.extract(text)
    assert len(primary) == 4

    reg = [c for c in primary if c.claim_type == "registration_fee"]
    dep = [c for c in primary if c.claim_type == "refundable_deposit"]
    inst = [c for c in primary if c.claim_type == "installment_schedule"]
    assert len(reg) == 1 and reg[0].amount == "₹1,000"
    assert len(dep) == 1 and dep[0].amount == "₹1,000"
    assert len(inst) == 2 and all(i.amount == "₹1,500" for i in inst)


def test_case8_full_pipeline_intern_vision_with_examples_keeps_exact_four_claims_and_high_risk(
    tmp_path: Path,
) -> None:
    """End-to-end check on Intern Vision email with prose repetition and Example block."""
    db_path = str(tmp_path / "stage4231.db")
    init_sqlite_schema(db_path)
    old_date = (datetime.now(timezone.utc) - timedelta(days=700)).isoformat()

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=[f"mx.{hostname}"])

    def _http(req: httpx.Request) -> httpx.Response:
        if req.url.host == "rdap.org":
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": old_date}]},
            )
        if req.url.path in {"/careers", "/jobs"}:
            return httpx.Response(404, headers={"Content-Type": "text/html"}, content=b"<html>404</html>")
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>InternVision</title></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_svc = DomainDnsService(dns_adapter=_Dns(), safe_http_client=safe_rdap, rdap_enabled=True)
    norm = UrlNormalizationService()

    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter()],
            cache_repo=SqliteThreatCacheRepository(db_path),
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(db_path),
    )
    orch = OpportunityAnalysisOrchestrator(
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

    env = ContentEnvelope(
        input_type=InputType.PAGE,
        provenance=SourceProvenance(
            source=IngestionSource.BROWSER_PAGE,
            page_url="https://mail.google.com/mail/u/0/#inbox/FMfcgzGtw",
        ),
        consent=ConsentMetadata(consent_granted=True, consent_scope="on_demand_scan"),
        sender_email="johankingsley23@gmail.com",
        title="INTERN VISION REFERRAL PROGRAM",
        text_content=(
            "Thirumala reddy <thirumala@internvision.in>\n"
            "When a friend enrolls through your link, Intern Vision pays you ₹800!\n"
            "Earn ₹800 per successful referral.\n"
            "Total program fee is ₹3,500. The ₹3,500 total program fee covers training.\n"
            "Pay ₹2,000 at registration, and remaining ₹1,500 within 3–5 working days of the first payment.\n\n"
            "Illustration / Sample Calculation:\n"
            "Suppose 1 friend joins: they pay ₹2,000 at registration and remaining ₹1,500 later; Intern Vision pays you ₹800.\n"
            "Register at https://forms.gle/internVisionRef"
        ),
        extracted_links=[ExtractedLinkHint(url="https://forms.gle/internVisionRef", anchor_text="Register")],
        metadata={"identity_source": "gmail_dom_sender"},
    )
    report = asyncio.run(orch.analyze_envelope(env))

    assert report.context_category == ContextCategory.REFERRAL_PROGRAM
    assert report.status == RiskStatus.HIGH_RISK_SUSPICIOUS
    assert len(report.claims.financial_claims) == 4
    by_type = {fc.claim_type: fc.amount for fc in report.claims.financial_claims}
    assert by_type == {
        "referral_reward": "₹800",
        "program_fee": "₹3,500",
        "registration_fee": "₹2,000",
        "installment_schedule": "₹1,500",
    }
    assert len(report.claims.illustrative_financial_claims) >= 2
    assert report.claims.stipend_or_salary is None


def test_full_payment_option_and_restated_installment_dedup() -> None:
    """Part C regression: preserves 'full-payment option' as program_fee and deduplicates restated ₹1,500."""
    extractor = FinancialClaimExtractor()
    text = (
        "Option 1: Full-payment option — ₹3,500\n"
        "Option 2: Split payment: Pay ₹2,000 at registration, remaining ₹1,500 within 3–5 working days of the first payment.\n"
        "Note: Remaining ₹1,500 balance is due later.\n"
        "Intern Vision pays you ₹800 per successful referral.\n\n"
        "Example:\n"
        "Suppose 1 friend joins: they pay ₹2,000 at registration and remaining ₹1,500 within 3–5 working days.\n"
    )
    primary, examples = extractor.extract_partitioned(text)
    assert len(primary) == 4
    by_type = {c.claim_type: c for c in primary}
    assert by_type["program_fee"].amount == "₹3,500"
    assert by_type["registration_fee"].amount == "₹2,000"
    assert by_type["installment_schedule"].amount == "₹1,500"
    assert by_type["referral_reward"].amount == "₹800"
    assert len(examples) == 2
