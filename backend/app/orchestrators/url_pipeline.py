"""Shared URL Threat Intelligence orchestration pipeline.

Connects:
1. UrlNormalizationService
2. ThreatIntelService (cached via SqliteThreatCacheRepository)
3. DomainDnsService
4. RedirectAnalysisService (via SSRF-safe SafeHttpClient)
5. Evidence Ledger & RiskPolicyEngine
6. Unified RiskReportResponse + anonymized ScanMetadataRecord persistence
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
from uuid import uuid4

from app.core.exceptions import InputValidationError
from app.core.pipeline_timing import timed_await, timed_pipeline, timed_stage, timed_url_scan
from app.opportunity_intel.brand_intelligence import RECOGNIZED_ATS_DOMAINS
from app.opportunity_intel.user_content_hosts import (
    DEFAULT_USER_CONTENT_HOSTING_RULES,
    is_user_content_hosting_url,
)
from app.risk.policy import CoverageTelemetry, RiskPolicyEngine
from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    RiskStatus,
    Severity,
    SourceType,
)
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import (
    CheckCoverageDTO,
    ClaimsDTO,
    DomainReputationDTO,
    FindingDTO,
    RiskReportResponse,
    ThreatCampaignHintDTO,
    UrlScanDTO,
)
from app.services.domain_dns import DomainDnsResult, DomainDnsService
from app.services.domain_reputation import DomainReputationService, ReputationAnalysisResult
from app.services.redirect_analysis import RedirectAnalysisResult, RedirectAnalysisService
from app.services.threat_intel import ThreatIntelResult, ThreatIntelService
from app.services.url_normalization import NormalizedUrlResult, UrlNormalizationService
from app.storage.repositories import ScanMetadataRecord, ScanMetadataRepositoryPort


@dataclass(frozen=True, slots=True)
class SingleUrlExecution:
    """Reusable Stage 2 URL execution bundle consumed by both /analyze/url and Stage 3."""

    normalized: NormalizedUrlResult
    url_dto: UrlScanDTO
    findings: list[FindingDTO] = field(default_factory=list)
    checks_performed: list[str] = field(default_factory=list)
    checks_not_performed: list[str] = field(default_factory=list)
    check_coverage: list[CheckCoverageDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    critical_failed: bool = False
    status: RiskStatus = RiskStatus.UNABLE_TO_VERIFY


_ENTERPRISE_ATS_DOMAINS = RECOGNIZED_ATS_DOMAINS
_GOOGLE_FORM_DOMAINS = frozenset({"forms.gle"})
_THIRD_PARTY_FORM_DOMAINS = frozenset({"typeform.com", "jotform.com", "airtable.com", "surveymonkey.com"})


def _classify_destination_kind(final_url: str | None, registrable_domain: str | None) -> str:
    dom = (registrable_domain or "").lower()
    if dom in _GOOGLE_FORM_DOMAINS or (
        dom == "google.com" and final_url and "docs.google.com/forms" in final_url.lower()
    ):
        return "google_forms"
    if dom in _THIRD_PARTY_FORM_DOMAINS:
        return "third_party_form"
    if any(dom == ats or dom.endswith(f".{ats}") for ats in _ENTERPRISE_ATS_DOMAINS):
        return "enterprise_ats"
    return "unknown_destination"


class SharedUrlScanPipeline:
    """Single shared URL threat-intelligence orchestrator reused across modules."""

    def __init__(
        self,
        *,
        normalizer: UrlNormalizationService,
        threat_intel: ThreatIntelService,
        domain_dns: DomainDnsService,
        redirect_analysis: RedirectAnalysisService,
        risk_policy: RiskPolicyEngine,
        reputation_service: DomainReputationService | None = None,
        metadata_repo: ScanMetadataRepositoryPort | None = None,
        user_content_hosting_rules: tuple[str, ...] = DEFAULT_USER_CONTENT_HOSTING_RULES,
    ) -> None:
        self._normalizer = normalizer
        self._threat_intel = threat_intel
        self._domain_dns = domain_dns
        self._redirect_analysis = redirect_analysis
        self._reputation = reputation_service or DomainReputationService()
        self._risk_policy = risk_policy
        self._metadata_repo = metadata_repo
        self._user_content_hosting_rules = user_content_hosting_rules

    @timed_url_scan
    async def scan_single_url(
        self,
        raw_url: str,
        *,
        raise_on_malformed: bool = False,
        claimed_company: str | None = None,
        claimed_domain: str | None = None,
        context_is_hiring: bool = False,
    ) -> SingleUrlExecution:
        """Execute Stage 2 URL checks on one URL without duplicating logic."""
        with timed_stage("normalize"):
            normalized = self._normalizer.normalize(
                raw_url,
                claimed_company=claimed_company,
                claimed_domain=claimed_domain,
                context_is_hiring=context_is_hiring,
            )

        if not normalized.is_valid and not normalized.findings:
            if raise_on_malformed:
                raise InputValidationError(
                    normalized.validation_error or "Invalid URL.",
                    details=[{"field": "url", "issue": normalized.validation_error or "invalid_url"}],
                )
            dto = UrlScanDTO(
                raw_url=raw_url,
                normalized_url=None,
                url_status=RiskStatus.UNABLE_TO_VERIFY,
                finding_codes=[],
            )
            return SingleUrlExecution(
                normalized=normalized,
                url_dto=dto,
                checks_performed=["url_normalization"],
                checks_not_performed=["threat_intelligence", "dns_rdap", "redirect_analysis"],
                check_coverage=[
                    CheckCoverageDTO(
                        check_name="url_normalization",
                        category="url_normalization",
                        status=CheckCoverageStatus.FAILED,
                        applicable=True,
                        detail=normalized.validation_error or "Malformed URL could not be parsed.",
                    ),
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped due to invalid URL syntax.",
                    ),
                    CheckCoverageDTO(
                        check_name="dns_lookup",
                        category="dns_rdap",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped due to invalid URL syntax.",
                    ),
                    CheckCoverageDTO(
                        check_name="safe_redirect_trace",
                        category="redirect_analysis",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped due to invalid URL syntax.",
                    ),
                ],
                limitations=[normalized.validation_error or "Malformed URL could not be analyzed."],
                critical_failed=True,
                status=RiskStatus.UNABLE_TO_VERIFY,
            )

        checks_performed: list[str] = ["url_normalization"]
        checks_not_performed: list[str] = []
        check_coverage: list[CheckCoverageDTO] = [
            CheckCoverageDTO(
                check_name="url_normalization",
                category="url_normalization",
                status=CheckCoverageStatus.COMPLETED,
                applicable=True,
            )
        ]
        extra_limitations: list[str] = []
        all_findings: list[FindingDTO] = list(normalized.findings)

        ti_result = ThreatIntelResult()
        dns_result: DomainDnsResult | None = None
        redir_result: RedirectAnalysisResult | None = None
        rep_result: ReputationAnalysisResult | None = None
        final_ti_hits: list[str] = []

        if not normalized.is_valid:
            checks_performed.append("url_safety_policy")
            checks_not_performed.extend(["threat_intelligence", "dns_rdap", "redirect_analysis"])
            check_coverage.extend(
                [
                    CheckCoverageDTO(
                        check_name="url_safety_policy",
                        category="url_normalization",
                        status=CheckCoverageStatus.COMPLETED,
                        applicable=True,
                        detail=normalized.validation_error,
                    ),
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped for unsafe or unsupported URL.",
                    ),
                    CheckCoverageDTO(
                        check_name="dns_lookup",
                        category="dns_rdap",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped for unsafe or unsupported URL.",
                    ),
                    CheckCoverageDTO(
                        check_name="safe_redirect_trace",
                        category="redirect_analysis",
                        status=CheckCoverageStatus.SKIPPED,
                        applicable=False,
                        detail="Skipped for unsafe or unsupported URL.",
                    ),
                ]
            )
            if normalized.validation_error:
                extra_limitations.append(
                    f"Active network inspection skipped: {normalized.validation_error}"
                )
            critical_failed = False
        else:
            assert normalized.normalized_url is not None
            assert normalized.ascii_host is not None

            ti_task = timed_await(
                "threat_intel",
                self._threat_intel.check_url(
                    normalized.normalized_url,
                    normalized.registrable_domain or normalized.ascii_host,
                ),
            )
            dns_task = self._domain_dns.analyze(normalized)
            redir_task = timed_await(
                "redirect_trace",
                self._redirect_analysis.analyze(normalized),
            )

            ti_result, dns_result, redir_result = await asyncio.gather(
                ti_task, dns_task, redir_task
            )

            all_findings.extend(ti_result.findings)
            all_findings.extend(dns_result.findings)
            all_findings.extend(redir_result.findings)

            extra_limitations.extend(ti_result.limitations)
            extra_limitations.extend(dns_result.limitations)
            extra_limitations.extend(redir_result.limitations)

            if (
                redir_result.final_url
                and redir_result.final_url != normalized.normalized_url
            ):
                with timed_stage("normalize"):
                    final_norm = self._normalizer.normalize(
                        redir_result.final_url,
                        claimed_company=claimed_company,
                        claimed_domain=claimed_domain,
                        context_is_hiring=context_is_hiring,
                    )
                if final_norm.is_valid and final_norm.normalized_url and final_norm.ascii_host:
                    all_findings.extend(final_norm.findings)
                    final_ti = await timed_await(
                        "threat_intel",
                        self._threat_intel.check_url(
                            final_norm.normalized_url,
                            final_norm.registrable_domain or final_norm.ascii_host,
                        ),
                    )
                    all_findings.extend(final_ti.findings)
                    final_ti_hits.extend(final_ti.hits)
                    extra_limitations.extend(final_ti.limitations)

            if ti_result.coverage == CheckCoverageStatus.COMPLETED:
                checks_performed.append("threat_intelligence")
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.COMPLETED,
                        applicable=True,
                        detail=f"Checked {ti_result.providers_checked} configured provider(s).",
                    )
                )
            elif ti_result.coverage == CheckCoverageStatus.PARTIAL:
                checks_performed.append("threat_intelligence")
                failed_names = [v.provider for v in ti_result.verdicts if v.status == "error"]
                suffix = ", ".join(failed_names) if failed_names else "provider"
                checks_not_performed.append(f"threat_intelligence ({suffix} failed/unavailable)")
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.PARTIAL,
                        applicable=True,
                        detail=f"{suffix} unavailable during lookup.",
                    )
                )
            elif ti_result.any_provider_configured:
                checks_not_performed.append("threat_intelligence (provider failed/timed out)")
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.FAILED,
                        applicable=True,
                        detail="Configured threat-intelligence providers failed or timed out.",
                    )
                )
            else:
                checks_not_performed.append("threat_intelligence (unconfigured)")
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="threat_intelligence",
                        category="threat_intel",
                        status=CheckCoverageStatus.UNAVAILABLE,
                        applicable=True,
                        detail="No live threat-intelligence credentials configured.",
                    )
                )

            if dns_result.dns_status == CheckCoverageStatus.COMPLETED:
                checks_performed.append("dns_lookup")
            else:
                checks_not_performed.append("dns_lookup (failed/unavailable)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="dns_lookup",
                    category="dns_rdap",
                    status=dns_result.dns_status,
                    applicable=True,
                    detail="Resolved A/AAAA/MX/TXT records." if dns_result.dns_status == CheckCoverageStatus.COMPLETED else "DNS lookup failed or timed out.",
                )
            )

            if dns_result.rdap_status == CheckCoverageStatus.COMPLETED:
                checks_performed.append("rdap_domain_age")
            else:
                checks_not_performed.append("rdap_domain_age (unavailable/skipped)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="rdap_domain_age",
                    category="dns_rdap",
                    status=dns_result.rdap_status,
                    applicable=dns_result.rdap_status != CheckCoverageStatus.SKIPPED,
                    detail="RDAP registration age retrieved." if dns_result.rdap_status == CheckCoverageStatus.COMPLETED else "RDAP lookup unavailable or skipped.",
                )
            )

            if redir_result.coverage in {CheckCoverageStatus.COMPLETED, CheckCoverageStatus.PARTIAL}:
                checks_performed.append("safe_redirect_trace")
            else:
                checks_not_performed.append("safe_redirect_trace (failed/timed out)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="safe_redirect_trace",
                    category="redirect_analysis",
                    status=redir_result.coverage,
                    applicable=True,
                )
            )

            ti_failed = ti_result.any_provider_configured and ti_result.coverage == CheckCoverageStatus.FAILED
            dns_and_redir_failed = (
                dns_result.dns_status == CheckCoverageStatus.FAILED
                and redir_result.coverage == CheckCoverageStatus.FAILED
            )
            no_ti_and_dns_or_redir_failed = (
                not ti_result.any_provider_configured
                and (
                    dns_result.dns_status == CheckCoverageStatus.FAILED
                    or redir_result.coverage == CheckCoverageStatus.FAILED
                )
            )
            critical_failed = ti_failed or dns_and_redir_failed or no_ti_and_dns_or_redir_failed

            rep_result = await timed_await(
                "domain_reputation",
                self._reputation.evaluate(
                    normalized=normalized,
                    dns_result=dns_result,
                    redir_result=redir_result,
                    ti_result=ti_result,
                    is_known_malicious_or_high_risk=bool(all_findings),
                ),
            )
            all_findings.extend(rep_result.findings)
            extra_limitations.extend(rep_result.limitations)
            checks_performed.append("domain_reputation_history")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="domain_reputation_history",
                    category="domain_reputation",
                    status=CheckCoverageStatus.COMPLETED,
                    applicable=True,
                    detail="Evaluated compromised-path, transport, and historical domain reputation.",
                )
            )

        final_url = (
            redir_result.final_url
            if redir_result and redir_result.final_url
            else normalized.normalized_url or normalized.raw_url
        )
        is_user_content_hosting = is_user_content_hosting_url(
            normalized.normalized_url or normalized.raw_url,
            self._user_content_hosting_rules,
        ) or is_user_content_hosting_url(final_url, self._user_content_hosting_rules)
        if is_user_content_hosting:
            host = normalized.ascii_host or "configured user-content host"
            checked_at = datetime.now(timezone.utc)
            all_findings.append(
                FindingDTO(
                    signal_code="OPP_USER_CONTENT_HOSTING_LINK",
                    title="Link Uses User-Created Hosting",
                    description=(
                        "This link points to a page anyone can create on a free hosting service, "
                        "so it does not show the organization published it."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.DETERMINISTIC_RULE,
                    source_reference=f"URL_HOST:{host}",
                    observed_at=checked_at,
                    checked_at=checked_at,
                    method="application_destination_check",
                    verification_method="user_content_hosting_check",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="application_destination",
                )
            )

        dedup_limitations = list(dict.fromkeys(extra_limitations))
        with timed_stage("policy_evaluation"):
            evaluation = self._risk_policy.evaluate(
                findings=all_findings,
                coverage=CoverageTelemetry(
                    checks_performed=checks_performed,
                    checks_not_performed=checks_not_performed,
                    critical_checks_failed=critical_failed,
                    extra_limitations=dedup_limitations,
                    context_category=ContextCategory.URL,
                    is_recruitment_related=False,
                    check_coverage=check_coverage,
                ),
            )

        combined_hits = list(dict.fromkeys(ti_result.hits + final_ti_hits))
        url_dto = self._build_url_dto(
            normalized=normalized,
            dns_result=dns_result,
            redir_result=redir_result,
            rep_result=rep_result,
            threat_intel_hits=combined_hits,
            url_status=evaluation.status,
            findings=evaluation.deduplicated_findings,
            is_user_content_hosting=is_user_content_hosting,
        )

        return SingleUrlExecution(
            normalized=normalized,
            url_dto=url_dto,
            findings=evaluation.deduplicated_findings,
            checks_performed=evaluation.checks_performed,
            checks_not_performed=evaluation.checks_not_performed,
            check_coverage=evaluation.check_coverage,
            limitations=evaluation.confidence_limitations,
            critical_failed=critical_failed,
            status=evaluation.status,
        )

    @timed_pipeline("url")
    async def analyze_envelope(self, envelope: ContentEnvelope) -> RiskReportResponse:
        """Execute Stage 2 URL threat-intelligence pipeline for a URL ContentEnvelope."""
        raw_url = envelope.primary_url
        if not raw_url:
            raise InputValidationError(
                "primary_url is required when analyzing a URL envelope.",
                details=[{"field": "primary_url", "issue": "required"}],
            )

        now = datetime.now(timezone.utc)
        scan_id = uuid4()
        execution = await self.scan_single_url(raw_url, raise_on_malformed=True)
        summary = self._build_summary(
            status=execution.status,
            normalized=execution.normalized,
            findings=execution.findings,
        )

        # Retrieve policy recommended action cleanly
        with timed_stage("url.policy_evaluation"):
            policy_eval = self._risk_policy.evaluate(
                findings=execution.findings,
                coverage=CoverageTelemetry(
                    checks_performed=execution.checks_performed,
                    checks_not_performed=execution.checks_not_performed,
                    critical_checks_failed=execution.critical_failed,
                    extra_limitations=execution.limitations,
                    context_category=ContextCategory.URL,
                    is_recruitment_related=False,
                    check_coverage=execution.check_coverage,
                ),
            )

        report = RiskReportResponse(
            scan_id=scan_id,
            input_type=envelope.input_type,
            context_category=ContextCategory.URL,
            status=policy_eval.status,
            summary=summary,
            claims=ClaimsDTO(source_platform=envelope.provenance.platform_hint),
            findings=policy_eval.deduplicated_findings,
            urls=[execution.url_dto],
            checks_performed=policy_eval.checks_performed,
            checks_not_performed=policy_eval.checks_not_performed,
            check_coverage=policy_eval.check_coverage,
            coverage_ratio=policy_eval.coverage_ratio,
            confidence_limitations=policy_eval.confidence_limitations,
            recommended_action=policy_eval.recommended_action,
            checked_at=now,
        )

        if self._metadata_repo is not None:
            await self._metadata_repo.save_metadata(
                ScanMetadataRecord(
                    scan_id=str(scan_id),
                    input_type=envelope.input_type.value,
                    status=policy_eval.status.value,
                    finding_codes=[f.signal_code for f in policy_eval.deduplicated_findings],
                    checked_at=now.isoformat(),
                )
            )

        return report

    @staticmethod
    def _build_url_dto(
        *,
        normalized: NormalizedUrlResult,
        dns_result: DomainDnsResult | None,
        redir_result: RedirectAnalysisResult | None,
        rep_result: ReputationAnalysisResult | None = None,
        threat_intel_hits: list[str],
        url_status: RiskStatus,
        findings: list[FindingDTO],
        is_user_content_hosting: bool = False,
    ) -> UrlScanDTO:
        final_url = (
            redir_result.final_url
            if redir_result and redir_result.final_url
            else normalized.normalized_url
        )
        final_domain = (
            redir_result.final_registrable_domain
            if redir_result and redir_result.final_registrable_domain
            else normalized.registrable_domain
        )
        return UrlScanDTO(
            raw_url=normalized.raw_url,
            normalized_url=normalized.normalized_url,
            registrable_domain=normalized.registrable_domain,
            is_idn_punycode=normalized.is_idn_punycode,
            redirect_chain=redir_result.redirect_chain if redir_result else [],
            final_url=final_url,
            final_domain=final_domain,
            threat_intel_hits=threat_intel_hits,
            dns_resolved=dns_result.dns_resolved if dns_result else False,
            domain_age_days=dns_result.domain_age_days if dns_result else None,
            url_status=url_status,
            destination_kind=_classify_destination_kind(final_url, final_domain),  # type: ignore[arg-type]
            is_user_content_hosting=is_user_content_hosting,
            finding_codes=[f.signal_code for f in findings],
            reputation=rep_result.reputation if rep_result else None,
            campaign_hints=rep_result.campaign_hints if rep_result else [],
        )

    @staticmethod
    def _build_summary(
        *,
        status: RiskStatus,
        normalized: NormalizedUrlResult,
        findings: list[FindingDTO],
    ) -> str:
        target = normalized.registrable_domain or normalized.ascii_host or "submitted URL"
        if status == RiskStatus.KNOWN_MALICIOUS:
            return f"Threat intelligence confirmed malicious activity associated with '{target}'."
        if status == RiskStatus.HIGH_RISK_SUSPICIOUS:
            top_titles = "; ".join(f.title for f in findings[:2])
            return f"High-risk indicators detected for '{target}': {top_titles}."
        if status == RiskStatus.NEEDS_VERIFICATION:
            top_titles = "; ".join(f.title for f in findings[:2])
            return f"'{target}' requires independent verification ({top_titles})."
        if status == RiskStatus.UNABLE_TO_VERIFY:
            return (
                f"Unable to complete sufficient verification checks for '{target}'. "
                "Do not assume the link is safe."
            )
        return (
            f"No known threat was detected for '{target}' within the checks completed. "
            "This is not a guarantee of safety."
        )
