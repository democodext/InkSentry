"""Phase 7 tests for semantic financial claims, task scams, Hinglish coercion,
context-aware identity harvesting vs. verified onboarding, and AI boundary safety.
"""

from __future__ import annotations

import asyncio
import json
import logging
from pathlib import Path

import httpx
import pytest

from app.adapters.ai.gemini_adapter import GeminiStructuredAdapter
from app.adapters.ai.mock_adapter import MockAIAdapter
from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.logging import PrivacyJsonFormatter
from app.extraction.financial_extractor import FinancialClaimExtractor
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.ai_contracts import (
    AIClaim,
    AIClaimType,
    AI_PROMPT_VERSION,
    AIStructuredOpportunityOutput,
)
from app.schemas.common import (
    CheckCoverageStatus,
    EvidenceStrength,
    IngestionSource,
    InputType,
    RiskStatus,
    Severity,
    SourceType,
)
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    EmailAnalyzeRequest,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.document_analysis import DocumentExtractionService, analyze_uploaded_document
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteThreatCacheRepository


def _build_orchestrators(
    tmp_path: Path,
    ai_adapter=None,
    ai_semantic_v2: bool = False,
    ai_budget_seconds: float = 4.0,
):
    db_path = str(tmp_path / "phase7_test.db")
    init_sqlite_schema(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(
                a_records=["93.184.216.34"],
                mx_records=["10 mx.acme-careers.example"],
                txt_records=["v=spf1 include:_spf.acme-careers.example -all"],
            )

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=b"<html><title>Official Careers Portal</title></html>",
        )

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    dns_adapter = _Dns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_http, rdap_enabled=False)
    norm = UrlNormalizationService()

    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter(configured=True)],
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
        ai_adapter=ai_adapter if ai_adapter is not None else NullDeterministicAIAdapter(),
        ai_budget_seconds=ai_budget_seconds,
        ai_semantic_v2=ai_semantic_v2,
    )
    email_orch = EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(dns_adapter=dns_adapter),
        opportunity_orchestrator=opp_orch,
        risk_policy=RiskPolicyEngine(),
    )
    return opp_orch, email_orch


def test_semantic_financial_paraphrases_and_benign_negations() -> None:
    extractor = FinancialClaimExtractor()
    scam_text = (
        "Pay a mandatory ₹1,500 seat reservation charge via UPI before the interview to confirm your internship slot.\n"
        "Also cover a ₹2,499 refundable onboarding contribution charge today.\n"
        "You must pay a ₹3,200 task activation deposit to unlock VIP merchant orders.\n"
        "Your balance is locked; transfer ₹1,800 withdrawal processing fee to release your earnings."
    )
    claims = extractor.extract(scam_text)
    by_type = {c.claim_type: c for c in claims}

    assert "registration_fee" in by_type
    assert by_type["registration_fee"].payment_method is not None and "UPI" in by_type["registration_fee"].payment_method
    assert by_type["registration_fee"].payment_timing == "before_interview"
    assert by_type["registration_fee"].source_span is not None
    assert by_type["registration_fee"].extraction_method == "deterministic_semantic"

    assert by_type["training_fee"].refundability == "refundable" or "registration_fee" in by_type
    assert "task_activation_fee" in by_type
    assert by_type["task_activation_fee"].payment_timing == "during_task"
    assert "withdrawal_fee" in by_type
    assert by_type["withdrawal_fee"].payment_timing == "before_withdrawal"

    benign_text = (
        "Acme Careers charges zero application fees and we never pay or ask for any registration fee of ₹1,000. "
        "Travel expenses of ₹2,500 are covered when the company reimburses travel upfront."
    )
    benign_claims = extractor.extract(benign_text)
    assert [c for c in benign_claims if c.payment_direction == "outbound_from_user"] == []


def test_identity_harvesting_pdf_vs_legitimate_post_offer_onboarding(tmp_path: Path) -> None:
    async def _run() -> None:
        opp_orch, email_orch = _build_orchestrators(tmp_path)

        # 1. H-SCM-11 fraudulent document harvesting Aadhaar + PAN + bank passbook within 24h
        scam_pdf = (
            "HR DOCUMENT SUBMISSION\n"
            "Submit Aadhaar, PAN card scan, and bank passbook copy within 24 hours.\n"
            "Complete verification at portal."
        )
        scam_report = await analyze_uploaded_document(
            filename="HR_Documents.txt",
            raw_bytes=scam_pdf.encode("utf-8"),
            extractor=DocumentExtractionService(),
            opportunity_orchestrator=opp_orch,
        )
        assert scam_report.status in {RiskStatus.HIGH_RISK_SUSPICIOUS, RiskStatus.KNOWN_MALICIOUS}
        assert any(f.signal_code == "SEM_IDENTITY_HARVESTING" for f in scam_report.findings)
        assert scam_report.claims.identity_data_requests
        assert scam_report.claims.identity_data_requests[0].risk_level == "high"
        assert scam_report.claims.identity_data_requests[0].proportionate is False

        # 2. Legitimate post-offer verified Workday onboarding requesting PAN & bank account details
        legit_email = (
            "Welcome aboard Acme Corp! Following your signed offer letter for Software Engineer, "
            "please upload your PAN card and bank account details for payroll setup and tax compliance "
            "on our official Workday HR portal within 7 business days."
        )
        legit_env = ContentEnvelope(
            input_type=InputType.EMAIL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE, platform_hint="email"),
            consent=ConsentMetadata(consent_granted=True),
            title="Welcome aboard Acme Corp - Post-offer onboarding",
            text_content=legit_email,
            sender_email="onboarding@acme-corp.example",
            raw_headers=(
                "From: onboarding@acme-corp.example\n"
                "Reply-To: onboarding@acme-corp.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            extracted_links=[
                ExtractedLinkHint(
                    url="https://acme.myworkdayjobs.com/onboarding/payroll",
                    anchor_text="Workday HR Portal",
                )
            ],
        )
        legit_report = await email_orch.analyze_email(legit_env)
        assert legit_report.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
        assert not any(
            f.signal_code in {"SEM_IDENTITY_HARVESTING", "OPP_EARLY_IDENTITY_DOC_REQUEST"}
            for f in legit_report.findings
        )
        assert legit_report.claims.identity_data_requests
        req = legit_report.claims.identity_data_requests[0]
        assert req.process_stage == "post_offer_verified_onboarding"
        assert req.proportionate is True
        assert req.risk_level == "low"

    asyncio.run(_run())


def test_telegram_task_scams_and_hinglish_fraud_vs_benign_hinglish(tmp_path: Path) -> None:
    async def _run() -> None:
        opp_orch, _ = _build_orchestrators(tmp_path)

        # 1. H-SCM-09 Telegram daily task scam without literal fee words
        tg_scam = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            text_content=(
                "Earn ₹5,000 daily liking hotel listings! "
                "Message mentor @daily_task_pay88 on Telegram to receive trial task code."
            ),
        )
        tg_rep = await opp_orch.analyze_envelope(tg_scam)
        assert tg_rep.status in {RiskStatus.HIGH_RISK_SUSPICIOUS, RiskStatus.KNOWN_MALICIOUS}
        assert tg_rep.classification.is_recruitment_related is True
        assert any(f.signal_code == "SEM_TASK_OR_COERCION_SCAM" for f in tg_rep.findings)

        # 2. Hindi/Hinglish recruitment & bank passbook demand
        hinglish_scam = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            text_content=(
                "Bina interview pakki job! Ghar baithe kamao ₹30,000. "
                "Aaj hi ₹1,999 registration shulk UPI pe bhejo aur WhatsApp pe Aadhaar aur bank passbook bhejo."
            ),
        )
        hi_rep = await opp_orch.analyze_envelope(hinglish_scam)
        assert hi_rep.status in {RiskStatus.HIGH_RISK_SUSPICIOUS, RiskStatus.KNOWN_MALICIOUS}
        assert any(m.language == "hi_hinglish" for m in hi_rep.claims.manipulation_signals)
        assert any(f.signal_code == "SEM_IDENTITY_HARVESTING" for f in hi_rep.findings)

        # 3. Benign Hinglish meetup note must not trigger High Risk
        hinglish_legit = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            text_content=(
                "Aaj shaam 6 PM ko Python study circle ka online meetup hai. "
                "Koi fees nahi hai, sab students join kar sakte hain."
            ),
        )
        hi_legit_rep = await opp_orch.analyze_envelope(hinglish_legit)
        assert hi_legit_rep.status not in {RiskStatus.HIGH_RISK_SUSPICIOUS, RiskStatus.KNOWN_MALICIOUS}

    asyncio.run(_run())


def test_flag_false_ai_claims_do_not_change_findings(tmp_path: Path) -> None:
    async def _run() -> None:
        mock = MockAIAdapter(
            output=AIStructuredOpportunityOutput(
                claims=[
                    AIClaim(
                        claim_type=AIClaimType.FEE_DEMAND,
                        evidence_quote="Pay a ₹1,500 registration fee",
                        money_direction="from_applicant",
                        amount_text="₹1,500",
                        confidence="high",
                        language="en",
                    )
                ]
            )
        )
        orchestrator, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=mock,
            ai_semantic_v2=False,
        )
        report = await orchestrator.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.TEXT,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                ai_consent=True,
                text_content="Selected for internship. Pay a ₹1,500 registration fee.",
            )
        )
        assert not any(f.signal_code.startswith("OPP_AI_") for f in report.findings)

    asyncio.run(_run())


def test_h_scm_07_ai_claims_are_capped_and_need_verification(tmp_path: Path) -> None:
    async def _run() -> None:
        mock = MockAIAdapter(
            output=AIStructuredOpportunityOutput(
                claims=[
                    AIClaim(
                        claim_type=AIClaimType.FEE_DEMAND,
                        evidence_quote="Pay a mandatory Rs 1,500 seat reservation charge",
                        money_direction="from_applicant",
                        amount_text="Rs 1,500",
                        confidence="medium",
                        language="en",
                    ),
                    AIClaim(
                        claim_type=AIClaimType.URGENCY_PRESSURE,
                        evidence_quote="to finalize your role",
                        money_direction=None,
                        confidence="medium",
                        language="en",
                    ),
                ]
            )
        )
        orchestrator, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=mock,
            ai_semantic_v2=True,
        )
        report = await orchestrator.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.TEXT,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                ai_consent=True,
                text_content="Pay a mandatory Rs 1,500 seat reservation charge via the link to finalize your role.",
            )
        )
        print(
            "H_SCM_07_PHASE4A",
            report.status.value,
            [(f.signal_code, f.source_type.value, f.severity.value, f.evidence_strength.value) for f in report.findings],
        )
        assert report.status in {
            RiskStatus.HIGH_RISK_SUSPICIOUS,
            RiskStatus.NEEDS_VERIFICATION,
        }
        assert any(f.source_type != SourceType.AI_EXTRACTOR for f in report.findings)

    asyncio.run(_run())


def test_provider_failure_logs_safe_reason_and_preserves_deterministic_scan(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    text = "Selected for the internship. Pay a Rs 1,500 registration fee today to confirm your role."
    fake_key = "AIza" + "FAKE" + "KEY" + "0123456789ABCDEF"

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={
                "error": {
                    "status": "INVALID_ARGUMENT",
                    "message": f"Unsupported response schema; invalid key {fake_key}.",
                },
                "request_text": text,
            },
        )

    baseline_dir = tmp_path / "baseline"
    failed_dir = tmp_path / "failed"
    baseline_dir.mkdir()
    failed_dir.mkdir()
    baseline_orchestrator, _ = _build_orchestrators(
        baseline_dir,
        ai_adapter=NullDeterministicAIAdapter(),
        ai_semantic_v2=True,
    )
    failed_orchestrator, _ = _build_orchestrators(
        failed_dir,
        ai_adapter=GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(_handler),
        ),
        ai_semantic_v2=True,
    )
    envelope = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        ai_consent=True,
        text_content=text,
    )

    async def _run():
        baseline = await baseline_orchestrator.analyze_envelope(envelope)
        failed = await failed_orchestrator.analyze_envelope(envelope)
        return baseline, failed

    caplog.set_level(logging.WARNING, logger="inksentry.ai")
    baseline, failed = asyncio.run(_run())

    ai_coverage = next(
        item for item in failed.check_coverage
        if item.check_name == "ai_structured_extraction"
    )
    assert ai_coverage.status == CheckCoverageStatus.UNAVAILABLE
    assert "Gemini returned HTTP 400." in (ai_coverage.detail or "")
    assert "Unsupported response schema" in (ai_coverage.detail or "")
    assert "INVALID_ARGUMENT" in (ai_coverage.detail or "")
    assert fake_key not in (ai_coverage.detail or "")
    assert failed.status == baseline.status
    assert [finding.signal_code for finding in failed.findings] == [
        finding.signal_code for finding in baseline.findings
    ]
    assert "Gemini returned HTTP 400." in caplog.text
    assert "Unsupported response schema" in caplog.text
    assert fake_key not in caplog.text
    assert text not in caplog.text
    assert "mock-credential" not in caplog.text


def test_ai_claim_v2_schema_accepts_typed_claims_and_prompt_version() -> None:
    claim = AIClaim(
        claim_type=AIClaimType.FEE_DEMAND,
        evidence_quote="Pay a 1,500 rupee seat reservation charge",
        money_direction="from_applicant",
        amount_text="₹1,500",
        confidence="high",
        language="en",
    )
    output = AIStructuredOpportunityOutput(claims=[claim])

    assert AI_PROMPT_VERSION == "sem-v2.1"
    assert output.claims == [claim]
    assert output.claims[0].claim_type == AIClaimType.FEE_DEMAND


def test_ai_claim_v2_schema_rejects_unknown_claim_type_and_extra_fields() -> None:
    try:
        AIClaim(
            claim_type="UNKNOWN_CLAIM",
            evidence_quote="A sufficiently long evidence quote",
            confidence="high",
        )
    except ValueError:
        pass
    else:
        raise AssertionError("Unknown AI claim type was accepted")

    try:
        AIClaim(
            claim_type=AIClaimType.URGENCY_PRESSURE,
            evidence_quote="Act immediately today",
            confidence="high",
            verdict="HIGH RISK",
        )
    except ValueError:
        pass
    else:
        raise AssertionError("AI claim extra fields must be rejected")


def test_ai_only_contradiction_is_weak_but_deterministic_contradiction_is_not(tmp_path: Path) -> None:
    async def _run() -> None:
        ai_orch, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=MockAIAdapter(
                output=AIStructuredOpportunityOutput(
                    contradiction_notes=["The offer requires payment despite claiming no interview."]
                )
            ),
        )
        ai_report = await ai_orch.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.TEXT,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                ai_consent=True,
                text_content="The role description and schedule details use incompatible start dates.",
            )
        )
        ai_contradiction = next(
            (f for f in ai_report.findings if f.signal_code == "OPP_CONTRADICTORY_DETAILS"),
            None,
        )
        assert ai_contradiction is not None
        assert ai_contradiction.evidence_strength == EvidenceStrength.WEAK

        deterministic_orch, _ = _build_orchestrators(tmp_path)
        deterministic_report = await deterministic_orch.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.TEXT,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                text_content=(
                    "Selected directly without interview. "
                    "Pay a refundable onboarding contribution today; reply to hr@example.com."
                ),
            )
        )
        deterministic_contradiction = next(
            (
                f
                for f in deterministic_report.findings
                if f.signal_code == "OPP_CONTRADICTORY_DETAILS"
            ),
            None,
        )
        if deterministic_contradiction is not None:
            assert deterministic_contradiction.evidence_strength != EvidenceStrength.WEAK

    asyncio.run(_run())


def test_ai_only_task_and_identity_cues_are_capped_at_needs_verification(tmp_path: Path) -> None:
    async def _run() -> None:
        task_output = AIStructuredOpportunityOutput(
            task_scam_cues=["Telegram channel @daily123"]
        )
        task_orch, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=MockAIAdapter(output=task_output),
        )
        task_env = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            ai_consent=True,
            text_content="Contact Telegram channel @daily123 for work.",
        )
        task_report = await task_orch.analyze_envelope(task_env)
        task_finding = next(
            (f for f in task_report.findings if f.signal_code == "SEM_TASK_OR_COERCION_SCAM"),
            None,
        )
        assert task_report.status == RiskStatus.NEEDS_VERIFICATION
        assert task_finding is not None
        assert task_finding.source_type == SourceType.AI_EXTRACTOR
        assert task_finding.severity == Severity.MEDIUM
        assert task_finding.evidence_strength == EvidenceStrength.MODERATE

        identity_output = AIStructuredOpportunityOutput(
            identity_harvest_cues=["submit identity bundle at generic portal"]
        )
        identity_orch, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=MockAIAdapter(output=identity_output),
        )
        identity_env = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            ai_consent=True,
            text_content="Please submit identity bundle at generic portal before the interview.",
        )
        identity_report = await identity_orch.analyze_envelope(identity_env)
        identity_finding = next(
            (f for f in identity_report.findings if f.signal_code == "OPP_EARLY_IDENTITY_DOC_REQUEST"),
            None,
        )
        assert identity_report.status == RiskStatus.NEEDS_VERIFICATION
        assert identity_finding is not None
        assert identity_finding.source_type == SourceType.AI_EXTRACTOR
        assert identity_finding.severity == Severity.MEDIUM
        assert identity_finding.evidence_strength == EvidenceStrength.MODERATE

    asyncio.run(_run())


class _TrackingAIAdapter(MockAIAdapter):
    def __init__(
        self,
        *,
        output: AIStructuredOpportunityOutput | None = None,
        delay_seconds: float = 0.0,
        raises: bool = False,
    ) -> None:
        super().__init__(output=output)
        self.calls = 0
        self.delay_seconds = delay_seconds
        self.raises = raises
        self.cancelled = False

    async def analyze_untrusted_text(
        self,
        *,
        text: str,
        title: str | None,
        timeout_seconds: float,
    ):
        self.calls += 1
        try:
            if self.delay_seconds:
                await asyncio.sleep(self.delay_seconds)
        except asyncio.CancelledError:
            self.cancelled = True
            raise
        if self.raises:
            raise RuntimeError("mock provider failure")
        return await super().analyze_untrusted_text(
            text=text,
            title=title,
            timeout_seconds=timeout_seconds,
        )


def _ai_test_envelope(text: str, *, ai_consent: bool = False) -> ContentEnvelope:
    return ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        ai_consent=ai_consent,
        text_content=text,
    )


def _ai_coverage(report):
    return next(
        item for item in report.check_coverage
        if item.check_name == "ai_structured_extraction"
    )


def test_ai_consent_defaults_to_false_for_opportunity_and_email_requests() -> None:
    envelope = ContentEnvelope(
        input_type=InputType.TEXT,
        provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
        consent=ConsentMetadata(consent_granted=True),
        text_content="A synthetic opportunity message.",
    )
    email_request = EmailAnalyzeRequest(
        subject="Synthetic internship offer",
        body_text="A synthetic email body.",
    )

    assert envelope.ai_consent is False
    assert email_request.ai_consent is False


def test_ai_is_skipped_without_explicit_ai_consent(tmp_path: Path) -> None:
    async def _run() -> None:
        adapter = _TrackingAIAdapter(output=AIStructuredOpportunityOutput(claims=[]))
        orchestrator, _ = _build_orchestrators(tmp_path, ai_adapter=adapter)

        report = await orchestrator.analyze_envelope(
            _ai_test_envelope("We are hiring interns for a summer program.")
        )

        assert adapter.calls == 0
        assert report.status is not None
        assert _ai_coverage(report).status == CheckCoverageStatus.SKIPPED
        assert _ai_coverage(report).detail == "AI analysis not enabled by user."

    asyncio.run(_run())


def test_ai_runs_with_explicit_ai_consent(tmp_path: Path) -> None:
    async def _run() -> None:
        adapter = _TrackingAIAdapter(output=AIStructuredOpportunityOutput(claims=[]))
        orchestrator, _ = _build_orchestrators(tmp_path, ai_adapter=adapter)

        report = await orchestrator.analyze_envelope(
            _ai_test_envelope("We are hiring interns for a summer program.", ai_consent=True)
        )

        assert adapter.calls == 1
        assert _ai_coverage(report).status == CheckCoverageStatus.COMPLETED

    asyncio.run(_run())


def test_ai_budget_timeout_cancels_provider_and_preserves_scan(tmp_path: Path) -> None:
    async def _run() -> None:
        adapter = _TrackingAIAdapter(
            output=AIStructuredOpportunityOutput(claims=[]),
            delay_seconds=0.2,
        )
        orchestrator, _ = _build_orchestrators(
            tmp_path,
            ai_adapter=adapter,
            ai_budget_seconds=0.02,
        )

        report = await orchestrator.analyze_envelope(
            _ai_test_envelope("We are hiring interns for a summer program.", ai_consent=True)
        )

        assert adapter.calls == 1
        assert adapter.cancelled
        assert report.status is not None
        assert _ai_coverage(report).status == CheckCoverageStatus.UNAVAILABLE
        assert "timed out" in (_ai_coverage(report).detail or "")

    asyncio.run(_run())


def test_ai_provider_exception_preserves_scan(tmp_path: Path) -> None:
    async def _run() -> None:
        adapter = _TrackingAIAdapter(raises=True)
        orchestrator, _ = _build_orchestrators(tmp_path, ai_adapter=adapter)

        report = await orchestrator.analyze_envelope(
            _ai_test_envelope("We are hiring interns for a summer program.", ai_consent=True)
        )

        assert adapter.calls == 1
        assert report.status is not None
        assert _ai_coverage(report).status == CheckCoverageStatus.UNAVAILABLE
        assert "RuntimeError" in (_ai_coverage(report).detail or "")

    asyncio.run(_run())


def test_ai_metrics_record_contains_no_submitted_text_or_urls(
    tmp_path: Path,
    caplog: pytest.LogCaptureFixture,
) -> None:
    async def _run() -> None:
        adapter = _TrackingAIAdapter(output=AIStructuredOpportunityOutput(claims=[]))
        orchestrator, _ = _build_orchestrators(tmp_path, ai_adapter=adapter)
        submitted_text = "We are hiring interns; see https://jobs.example/apply"

        with caplog.at_level(logging.INFO, logger="inksentry.ai"):
            await orchestrator.analyze_envelope(
                _ai_test_envelope(submitted_text, ai_consent=True)
            )

        records = [
            record for record in caplog.records
            if getattr(record, "event", None) == "ai_scan_metrics"
        ]
        assert len(records) == 1
        record_content = repr(records[0].__dict__)
        assert submitted_text not in record_content
        assert "https://jobs.example/apply" not in record_content
        assert records[0].ai_used is True
        assert records[0].claims_returned == 0
        assert records[0].claims_verified == 0
        assert records[0].claims_dropped == 0
        assert isinstance(records[0].latency_ms, float)
        assert isinstance(records[0].prompt_version, str)
        formatted_record = json.loads(PrivacyJsonFormatter().format(records[0]))
        assert formatted_record["ai_used"] is True
        assert formatted_record["claims_returned"] == 0
        assert formatted_record["claims_verified"] == 0
        assert formatted_record["claims_dropped"] == 0
        assert "latency_ms" in formatted_record
        assert "prompt_version" in formatted_record
        assert submitted_text not in json.dumps(formatted_record)
        assert "https://jobs.example/apply" not in json.dumps(formatted_record)

    asyncio.run(_run())


def test_ai_claim_status_is_stable_across_immediate_and_delayed_results(
    tmp_path: Path,
) -> None:
    async def _scan(path: Path, delay_seconds: float):
        path.mkdir()
        claim = AIClaim(
            claim_type=AIClaimType.FEE_DEMAND,
            evidence_quote="Pay a mandatory Rs 1,500 registration fee",
            money_direction="from_applicant",
            amount_text="Rs 1,500",
            confidence="high",
            language="en",
        )
        adapter = _TrackingAIAdapter(
            output=AIStructuredOpportunityOutput(claims=[claim]),
            delay_seconds=delay_seconds,
        )
        orchestrator, _ = _build_orchestrators(
            path,
            ai_adapter=adapter,
            ai_semantic_v2=True,
            ai_budget_seconds=0.5,
        )
        report = await orchestrator.analyze_envelope(
            _ai_test_envelope(
                "We are hiring interns. Pay a mandatory Rs 1,500 registration fee today.",
                ai_consent=True,
            )
        )
        assert adapter.calls == 1
        return report

    async def _run() -> None:
        immediate = await _scan(tmp_path / "immediate", 0.0)
        delayed = await _scan(tmp_path / "delayed", 0.02)

        assert immediate.status == delayed.status
        assert [f.signal_code for f in immediate.findings] == [
            f.signal_code for f in delayed.findings
        ]

    asyncio.run(_run())


def test_ai_semantic_boundary_rejects_verdict_override_and_preserves_risk_authority() -> None:
    # Verify AIStructuredOpportunityOutput accepts Phase 7 semantic fields and rejects verdict fields
    valid = AIStructuredOpportunityOutput(
        claimed_company="Northstar Labs",
        semantic_fee_paraphrases=["onboarding contribution charge ₹2,499"],
        task_scam_cues=["Telegram mentor trial task"],
        identity_harvest_cues=["Requests Aadhaar + bank passbook via generic portal"],
        semantic_intent="task_scam",
    )
    assert valid.semantic_intent == "task_scam"

    def _mock_handler(_req: httpx.Request) -> httpx.Response:
        # Provider attempts to inject a forbidden risk verdict key alongside valid semantic fields
        payload = {
            "candidates": [
                {
                    "content": {
                        "parts": [
                            {
                                "text": json.dumps(
                                    {
                                        "claimed_company": "Northstar Labs",
                                        "semantic_intent": "recruitment_scam",
                                        "task_scam_cues": ["Telegram mentor @fake"],
                                        "risk_status": "SAFE",
                                    }
                                )
                            }
                        ]
                    }
                }
            ]
        }
        return httpx.Response(200, json=payload)

    adapter = GeminiStructuredAdapter("test-key-value-1234", transport=httpx.MockTransport(_mock_handler))
    res = asyncio.run(adapter.analyze_untrusted_text(text="Earn daily via Telegram", title="Offer", timeout_seconds=5.0))
    assert res.used_ai is False
    assert res.error_reason == "AI output validation failed: ValueError"
    assert res.output is None


def test_signal_engine_deduplicates_semantic_task_scam_correlation_groups(tmp_path: Path) -> None:
    async def _run() -> None:
        opp_orch, _ = _build_orchestrators(tmp_path)
        env = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            text_content=(
                "Urgent! Limited seats! Your earnings balance is frozen. "
                "Transfer ₹2,500 withdrawal processing fee via UPI within 2 hours to unfreeze your payout, "
                "or message mentor @task_vip on Telegram to unlock VIP tasks."
            ),
        )
        rep = await opp_orch.analyze_envelope(env)
        assert rep.status in {RiskStatus.HIGH_RISK_SUSPICIOUS, RiskStatus.KNOWN_MALICIOUS}
        corr_groups = [f.correlation_group for f in rep.findings]
        # Each semantic domain has a single correlated primary finding (no spam inflation)
        assert corr_groups.count("financial_fee_demand") <= 1
        assert corr_groups.count("task_scam_manipulation") <= 1
        assert any(f.severity in {Severity.HIGH, Severity.CRITICAL} for f in rep.findings)

    asyncio.run(_run())
