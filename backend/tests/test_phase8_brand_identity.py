"""Phase 8 tests for dynamic brand intelligence, homographs, deceptive subdomains,
recruiter impersonation, ATS alignment, transport/aged-domain caution, and correlation deduplication.
"""

from __future__ import annotations

import asyncio
from pathlib import Path

import httpx

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.opportunity_intel.brand_intelligence import DynamicBrandIntelligenceEngine
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, IngestionSource, InputType, RiskStatus, VerificationStatus
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    EmailAnalyzeRequest,
    ExtractedLinkHint,
    SourceProvenance,
)
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import SqliteThreatCacheRepository


def _build_phase8_bundle(tmp_path: Path, *, aged_days: int = 1200, with_ti: bool = True, dns_fail: bool = False):
    db_path = str(tmp_path / f"phase8_{aged_days}_{with_ti}.db")
    init_sqlite_schema(db_path)

    class _Dns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            if dns_fail:
                return DnsRecordsSnapshot(lookup_error="Upstream DNS timeout")
            return DnsRecordsSnapshot(
                a_records=["93.184.216.34"],
                mx_records=[f"10 mx.{hostname}"],
                txt_records=[f"v=spf1 include:_spf.{hostname} -all"],
            )

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _http(req: httpx.Request) -> httpx.Response:
        if "rdap" in str(req.url):
            from datetime import datetime, timedelta, timezone

            reg = (datetime.now(timezone.utc) - timedelta(days=aged_days)).strftime("%Y-%m-%dT%H:%M:%SZ")
            return httpx.Response(
                200,
                headers={"Content-Type": "application/rdap+json"},
                json={"events": [{"eventAction": "registration", "eventDate": reg}]},
            )
        host = (req.url.host or "").lower()
        title = "Wipra Systems - Official Portal" if "wipra" in host else "Acme Corp Careers"
        return httpx.Response(
            200,
            headers={"Content-Type": "text/html"},
            content=f"<html><title>{title}</title><body>{title}</body></html>".encode("utf-8"),
        )

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_http))
    safe_rdap = SafeHttpClient(
        dns_resolver=make_dns_resolver(_pub),
        transport=httpx.MockTransport(_http),
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    dns_adapter = _Dns()
    dns_svc = DomainDnsService(dns_adapter=dns_adapter, safe_http_client=safe_rdap, rdap_enabled=True)
    norm = UrlNormalizationService()
    ti_providers = (
        [
            MockThreatIntelAdapter(
                provider_name="google_web_risk",
                malicious_urls={"https://aged-malware.example/login"},
                malicious_domains={"aged-malware.example"},
                configured=True,
            )
        ]
        if with_ti
        else []
    )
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
    return url_pipe, opp_orch, email_orch


def test_email_slogan_subject_uses_corporate_sender_domain_when_ai_disabled(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        _, _, email_orch = _build_phase8_bundle(tmp_path, with_ti=False)
        envelope = EmailAnalyzeRequest(
            subject="Welcome to ApnaCareer - Your Summer Virtual Training Journey Starts Now",
            body_text="We are inviting students to a summer internship program. Apply now.",
            sender_email="internship@apnacareer.co.in",
        ).to_content_envelope()

        report = await email_orch.analyze_email(envelope)

        assert report.claims.claimed_company == "Apnacareer"
        assert report.claims.claimed_organization == "Apnacareer"
        assert report.claims.claimed_company_domain == "apnacareer.co.in"

    asyncio.run(_run())


def test_dynamic_brand_engine_catches_unlisted_typosquats_and_subdomains_without_similarity_overreach(
    tmp_path: Path,
) -> None:
    async def _run() -> None:
        url_pipe, _, _ = _build_phase8_bundle(tmp_path, aged_days=900)

        # 1. Previously missed unlisted brand + lure typosquats (>400d aged domain)
        for scam_url in (
            "https://nvid1a-careers.example/apply",
            "https://ph0nepe-kyc.example/update",
            "https://str1pe-onboarding.example/hr",
            "https://sw1ggy-partner.example/join",
            "https://brand1fy-careers.example/apply",  # Completely novel unseen brand!
        ):
            rep = await url_pipe.analyze_envelope(
                ContentEnvelope(
                    input_type=InputType.URL,
                    provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                    consent=ConsentMetadata(consent_granted=True),
                    primary_url=scam_url,
                )
            )
            assert rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS, f"Expected HIGH RISK for {scam_url}, got {rep.status}"
            assert any(
                f.correlation_group == "domain_impersonation" and f.confidence == "high"
                for f in rep.findings
            )

        # 2. Deceptive subdomain impersonating ATS/company on unrelated host
        sub_rep = await url_pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://boards.greenhouse.io.verify-offer.example/apply",
            )
        )
        assert sub_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
        assert any(f.signal_code == "RULE_DECEPTIVE_SUBDOMAIN_BRAND" for f in sub_rep.findings)

        # 3. Unicode mixed-script homograph attack
        homo_rep = await url_pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://\u0430pple-verify.example/login",
            )
        )
        assert homo_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
        assert any(f.signal_code == "RULE_IDN_HOMOGRAPH_MIXED_SCRIPT" for f in homo_rep.findings)

        # 4. Pure edit-distance similarity ALONE (no lure, no obfuscation, no claimed contradiction) must NOT auto HIGH RISK!
        sim_rep = await url_pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://paypll.example/about",
            )
        )
        assert sim_rep.status == RiskStatus.NEEDS_VERIFICATION

        # 5. Benign technical alphanumeric domain ('web3-careers.example') must NOT trigger false fraud
        benign_rep = await url_pipe.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://web3-careers.example/jobs",
            )
        )
        assert benign_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED

    asyncio.run(_run())


def test_dynamic_claimed_company_vs_recruiter_and_fake_careers_portal(tmp_path: Path) -> None:
    async def _run() -> None:
        _, opp_orch, email_orch = _build_phase8_bundle(tmp_path, aged_days=1400)

        # 1. Dynamic unseen company ("Vanguard Robotics") impersonated by recruiter email & fake portal
        scam_env = ContentEnvelope(
            input_type=InputType.EMAIL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE, platform_hint="email"),
            consent=ConsentMetadata(consent_granted=True),
            title="Interview Offer - Vanguard Robotics",
            sender_email="hr@vanguarrd-careers.example",
            raw_headers="From: hr@vanguarrd-careers.example\nReply-To: hr@vanguarrd-careers.example\n",
            text_content=(
                "Vanguard Robotics (https://vanguardrobotics.example) invites you for Software Engineer interview. "
                "Confirm onboarding at https://vanguarrd-careers.example/portal."
            ),
            extracted_links=[ExtractedLinkHint(url="https://vanguarrd-careers.example/portal", anchor_text="Careers Portal")],
        )
        scam_rep = await email_orch.analyze_email(scam_env)
        assert scam_rep.status == RiskStatus.HIGH_RISK_SUSPICIOUS
        assert scam_rep.recruiter_verification is not None
        assert scam_rep.recruiter_verification.status == VerificationStatus.CONTRADICTED
        assert any(
            f.verification_method is not None and f.observed_at is not None and f.checked_at is not None
            for f in scam_rep.findings
        )
        # Ensure correlation_group deduplication holds (domain_impersonation appears <= 1 time)
        assert [f.correlation_group for f in scam_rep.findings].count("domain_impersonation") <= 1

        # 2. Similar-looking unrelated legitimate company ("Wipra Systems" on wipra.example vs "Wipro")
        wipra_env = ContentEnvelope(
            input_type=InputType.EMAIL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE, platform_hint="email"),
            consent=ConsentMetadata(consent_granted=True),
            title="Technical Interview - Wipra Systems",
            sender_email="talent@wipra.example",
            raw_headers=(
                "From: talent@wipra.example\n"
                "Authentication-Results: mx.google.com; spf=pass; dkim=pass; dmarc=pass\n"
            ),
            text_content=(
                "Hello, Wipra Systems (https://wipra.example) is hiring Backend Engineers. "
                "Apply through our official Greenhouse portal: https://boards.greenhouse.io/wipra/jobs/42."
            ),
            extracted_links=[
                ExtractedLinkHint(url="https://boards.greenhouse.io/wipra/jobs/42", anchor_text="Greenhouse Jobs")
            ],
        )
        wipra_rep = await email_orch.analyze_email(wipra_env)
        assert wipra_rep.status == RiskStatus.NO_KNOWN_THREAT_DETECTED
        assert wipra_rep.company_verification is not None
        assert wipra_rep.company_verification.status == VerificationStatus.CORROBORATED

        # 3. Mismatched external ATS slug stays cautious (NEEDS VERIFICATION, not auto HIGH RISK)
        ats_mismatch_env = ContentEnvelope(
            input_type=InputType.TEXT,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(consent_granted=True),
            text_content=(
                "Company: Acme Corp\nOfficial site: https://acmecorp.example\n"
                "Acme Corp is hiring a Data Analyst. Apply now at https://boards.greenhouse.io/totallyothercorp/jobs/99."
            ),
            extracted_links=[
                ExtractedLinkHint(url="https://boards.greenhouse.io/totallyothercorp/jobs/99", anchor_text="Apply")
            ],
        )
        ats_rep = await opp_orch.analyze_envelope(ats_mismatch_env)
        assert ats_rep.status == RiskStatus.NEEDS_VERIFICATION
        assert any(f.signal_code == "OPP_ATS_ORGANIZATION_MISMATCH" for f in ats_rep.findings)

    asyncio.run(_run())


def test_aged_domain_never_trusted_and_provider_failures_remain_explicit(tmp_path: Path) -> None:
    async def _run() -> None:
        url_pipe_aged, _, _ = _build_phase8_bundle(tmp_path, aged_days=2200, with_ti=True)
        # Aged malicious domain (>2000d) still flagged KNOWN MALICIOUS and includes aged-domain limitation
        mal_rep = await url_pipe_aged.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://aged-malware.example/login",
            )
        )
        assert mal_rep.status == RiskStatus.KNOWN_MALICIOUS
        assert any("aged" in lim.lower() for lim in mal_rep.confidence_limitations)

        # Insecure plaintext HTTP on login path flagged MODERATE -> NEEDS VERIFICATION
        http_rep = await url_pipe_aged.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="http://clean-portal.example/login",
            )
        )
        assert http_rep.status == RiskStatus.NEEDS_VERIFICATION
        assert any(f.signal_code == "RULE_INSECURE_HTTP_TRANSPORT" for f in http_rep.findings)

        # DNS failure remains explicit FAILED coverage, never clean NO KNOWN THREAT
        url_pipe_fail, _, _ = _build_phase8_bundle(tmp_path / "fail", aged_days=500, with_ti=False, dns_fail=True)
        fail_rep = await url_pipe_fail.analyze_envelope(
            ContentEnvelope(
                input_type=InputType.URL,
                provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
                consent=ConsentMetadata(consent_granted=True),
                primary_url="https://unknown-site.example/page",
            )
        )
        assert fail_rep.status != RiskStatus.NO_KNOWN_THREAT_DETECTED
        dns_cov = next(c for c in fail_rep.check_coverage if c.check_name == "dns_lookup")
        assert dns_cov.status == CheckCoverageStatus.FAILED

        # Dynamic engine unit check for ATS relationship
        engine = DynamicBrandIntelligenceEngine()
        rel, _ = engine.evaluate_ats_relationship(
            app_url="https://boards.greenhouse.io/acmecorp/jobs/1",
            claimed_company="Acme Corp",
            claimed_domain="acmecorp.example",
        )
        assert rel == "aligned_ats"

    asyncio.run(_run())
