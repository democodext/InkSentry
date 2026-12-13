"""Phase 6 tests for explicit CheckCoverageDTO metadata, coverage_ratio, and structured benchmark metrics."""

from __future__ import annotations

import asyncio
from pathlib import Path
import sys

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
from app.schemas.common import CheckCoverageStatus, IngestionSource, InputType, RiskStatus
from app.schemas.ingestion import ConsentMetadata, ContentEnvelope, SourceProvenance
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteThreatCacheRepository

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from evaluation.metrics import compute_category_breakdown, compute_structured_metrics  # noqa: E402


def _build_services(tmp_path: Path, *, with_ti: bool):
    db_path = str(tmp_path / f"cov_{with_ti}.db")
    init_sqlite_schema(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["10 mx.example"], txt_records=["v=spf1 -all"])

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html><title>Example Portal</title></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    dns_adapter = _Dns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_http, rdap_enabled=False)
    norm = UrlNormalizationService()

    ti_providers = [MockThreatIntelAdapter(configured=True)] if with_ti else []
    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(providers=ti_providers, cache_repo=SqliteThreatCacheRepository(db_path)),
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
    return url_pipe, email_orch


def test_url_and_email_reports_include_explicit_check_coverage_and_ratio(tmp_path: Path) -> None:
    async def _run() -> None:
        url_pipe_on, email_orch_on = _build_services(tmp_path, with_ti=True)
        url_pipe_off, _ = _build_services(tmp_path, with_ti=False)

        env_url = ContentEnvelope(
            input_type=InputType.URL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            primary_url="https://example.org/careers",
        )
        rep_on = await url_pipe_on.analyze_envelope(env_url)
        rep_off = await url_pipe_off.analyze_envelope(env_url)

        assert rep_on.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
        assert rep_on.coverage_ratio == 1.0
        assert rep_off.coverage_ratio is not None and rep_off.coverage_ratio < rep_on.coverage_ratio

        cov_by_name_on = {c.check_name: c for c in rep_on.check_coverage}
        cov_by_name_off = {c.check_name: c for c in rep_off.check_coverage}
        assert cov_by_name_on["threat_intelligence"].status == CheckCoverageStatus.COMPLETED
        assert cov_by_name_off["threat_intelligence"].status == CheckCoverageStatus.UNAVAILABLE
        assert cov_by_name_off["threat_intelligence"].applicable is True
        assert cov_by_name_off["rdap_domain_age"].applicable is False

        # Email without raw headers vs with raw headers reflects email_authentication_results_header coverage
        email_no_hdr = ContentEnvelope(
            input_type=InputType.EMAIL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            title="Schedule Update",
            text_content="Event ticket confirmed for tomorrow at 10 AM.",
            sender_email="events@example.org",
        )
        rep_email = await email_orch_on.analyze_email(email_no_hdr)
        email_cov = {c.check_name: c for c in rep_email.check_coverage}
        assert email_cov["email_authentication_results_header"].status == CheckCoverageStatus.UNAVAILABLE
        assert email_cov["email_authentication_results_header"].applicable is True
        assert email_cov["company_verification"].applicable is False
        assert email_cov["company_verification"].status == CheckCoverageStatus.SKIPPED

    asyncio.run(_run())


def test_structured_metrics_computation() -> None:
    rows = [
        {"true_label": "scam", "input_type": "url", "verdict": "KNOWN MALICIOUS", "coverage_ratio": 1.0},
        {"true_label": "scam", "input_type": "url", "verdict": "NO KNOWN THREAT DETECTED", "coverage_ratio": 0.75},
        {"true_label": "scam", "input_type": "text", "verdict": "NEEDS VERIFICATION", "coverage_ratio": 0.5},
        {"true_label": "legitimate", "input_type": "url", "verdict": "NO KNOWN THREAT DETECTED", "coverage_ratio": 1.0},
        {"true_label": "legitimate", "input_type": "email", "verdict": "HIGH RISK / SUSPICIOUS", "coverage_ratio": 1.0},
    ]
    overall = compute_structured_metrics(rows)
    assert overall["true_positives"] == 1
    assert overall["false_positives"] == 1
    assert overall["false_negatives_missed_clean"] == 1
    assert overall["scams_needs_verification"] == 1
    assert overall["precision"] == 0.5
    assert overall["recall_strict"] == round(1 / 3, 4)
    assert overall["false_positive_rate"] == 0.5
    assert overall["false_negative_rate_missed_clean"] == round(1 / 3, 4)
    assert overall["mean_check_coverage"] == 0.85

    by_type = compute_category_breakdown(rows, "input_type")
    assert set(by_type.keys()) == {"url", "text", "email"}
    assert by_type["url"]["true_positives"] == 1
