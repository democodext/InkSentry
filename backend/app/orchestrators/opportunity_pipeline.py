"""Stage 3 Opportunity Intelligence orchestration pipeline.

Connects:
1. Optional AIExtractionPort (sandboxed with PIIScrubber + PromptDefenseBoundary)
2. ContextClassifier
3. OpportunityExtractionService
4. SharedUrlScanPipeline (MANDATORY reuse for all extracted application URLs)
5. CompanyVerificationService & RecruiterVerificationService (separate verifiers)
6. OpportunitySignalEngine
7. RiskPolicyEngine (deterministic final RiskStatus owner)
8. Unified RiskReportResponse + anonymized ScanMetadataRecord
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timezone
from time import perf_counter
from uuid import uuid4

from app.adapters.ai.base import AIAnalysisResult, AIExtractionPort
from app.classification.context_classifier import ContextClassifier
from app.core.logging import get_logger
from app.core.pipeline_timing import timed_await, timed_pipeline, timed_stage
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.opportunity_intel.ai_claim_findings import build_ai_claim_findings
from app.orchestrators.url_pipeline import SharedUrlScanPipeline, SingleUrlExecution
from app.risk.policy import CoverageTelemetry, RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, ContextCategory, RiskStatus, VerificationStatus
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import (
    CheckCoverageDTO,
    CompanyVerificationDTO,
    FindingDTO,
    IdentityClaimDTO,
    RecruiterVerificationDTO,
    RiskReportResponse,
    UrlScanDTO,
)
from app.storage.repositories import ScanMetadataRecord, ScanMetadataRepositoryPort

_MAX_APPLICATION_URLS_TO_SCAN = 5
logger = get_logger("inksentry.ai")


@dataclass
class _AIExecution:
    task: asyncio.Task[tuple[AIAnalysisResult, float]] | None = None
    result: AIAnalysisResult | None = None
    latency_ms: float = 0.0
    coverage_recorded: bool = False


class OpportunityAnalysisOrchestrator:
    """Shared orchestrator for pages, messages, emails, and job/internship opportunities."""

    def __init__(
        self,
        *,
        classifier: ContextClassifier,
        extractor: OpportunityExtractionService,
        signal_engine: OpportunitySignalEngine,
        company_verifier: CompanyVerificationService,
        recruiter_verifier: RecruiterVerificationService,
        url_pipeline: SharedUrlScanPipeline,
        risk_policy: RiskPolicyEngine,
        ai_adapter: AIExtractionPort,
        metadata_repo: ScanMetadataRepositoryPort | None = None,
        ai_timeout_seconds: float = 6.0,
        ai_budget_seconds: float = 4.0,
        ai_semantic_v2: bool = False,
    ) -> None:
        self._classifier = classifier
        self._extractor = extractor
        self._signal_engine = signal_engine
        self._company_verifier = company_verifier
        self._recruiter_verifier = recruiter_verifier
        self._url_pipeline = url_pipeline
        self._risk_policy = risk_policy
        self._ai_adapter = ai_adapter
        self._metadata_repo = metadata_repo
        self._ai_timeout_seconds = ai_timeout_seconds
        self._ai_budget_seconds = ai_budget_seconds
        self._ai_semantic_v2 = ai_semantic_v2

    @timed_pipeline("opportunity")
    async def analyze_envelope(self, envelope: ContentEnvelope) -> RiskReportResponse:
        execution = _AIExecution()
        text_for_ai = (envelope.text_content or "").strip()
        if envelope.ai_consent and self._ai_adapter.is_configured and text_for_ai:
            execution.task = asyncio.create_task(
                timed_await(
                    "ai_call",
                    self._run_ai_with_budget(envelope, text_for_ai),
                )
            )
            await asyncio.sleep(0)
        try:
            return await self._analyze_envelope(envelope, execution)
        finally:
            await self._finish_ai_execution(execution)
            self._log_ai_metrics(execution)

    async def _run_ai_with_budget(
        self,
        envelope: ContentEnvelope,
        text_for_ai: str,
    ) -> tuple[AIAnalysisResult, float]:
        started = perf_counter()
        try:
            result = await asyncio.wait_for(
                self._ai_adapter.analyze_untrusted_text(
                    text=text_for_ai,
                    title=envelope.title,
                    timeout_seconds=self._ai_timeout_seconds,
                ),
                timeout=self._ai_budget_seconds,
            )
        except asyncio.TimeoutError:
            result = AIAnalysisResult(
                used_ai=False,
                provider=self._ai_adapter.provider_name,
                error_reason=f"AI provider timed out after {self._ai_budget_seconds:.1f} seconds.",
            )
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            result = AIAnalysisResult(
                used_ai=False,
                provider=self._ai_adapter.provider_name,
                error_reason=f"AI provider failed ({type(exc).__name__}).",
            )
        return result, round((perf_counter() - started) * 1000, 1)

    async def _resolve_ai_execution(
        self,
        execution: _AIExecution,
        checks_performed: list[str],
        checks_not_performed: list[str],
        check_coverage: list[CheckCoverageDTO],
        limitations: list[str],
    ) -> AIAnalysisResult | None:
        if execution.task is None:
            return execution.result
        try:
            execution.result, execution.latency_ms = await execution.task
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            execution.result = AIAnalysisResult(
                used_ai=False,
                provider=self._ai_adapter.provider_name,
                error_reason=f"AI provider failed ({type(exc).__name__}).",
            )
            logger.warning(
                "AI structured extraction task failed (%s)",
                self._ai_adapter.provider_name,
                extra={"event": "ai_provider_unavailable"},
            )

        if not execution.coverage_recorded:
            result = execution.result
            if result is not None and result.used_ai:
                checks_performed.append(f"ai_structured_extraction ({result.provider})")
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="ai_structured_extraction",
                        category="ai_extraction",
                        status=CheckCoverageStatus.COMPLETED,
                        applicable=True,
                        detail=f"Structured claims extracted via {result.provider}.",
                    )
                )
            else:
                provider = result.provider if result is not None else self._ai_adapter.provider_name
                checks_not_performed.append(f"ai_structured_extraction ({provider} unavailable)")
                error_reason = (
                    result.error_reason
                    if result is not None and result.error_reason
                    else f"{provider} unavailable."
                )
                logger.warning(
                    "AI structured extraction unavailable (%s): %s",
                    provider,
                    error_reason,
                    extra={"event": "ai_provider_unavailable"},
                )
                check_coverage.append(
                    CheckCoverageDTO(
                        check_name="ai_structured_extraction",
                        category="ai_extraction",
                        status=CheckCoverageStatus.UNAVAILABLE,
                        applicable=True,
                        detail=error_reason,
                    )
                )
                if result is not None and result.error_reason:
                    limitations.append(error_reason)
            execution.coverage_recorded = True
        return execution.result

    async def _finish_ai_execution(self, execution: _AIExecution) -> None:
        task = execution.task
        if task is None:
            return
        if not task.done():
            task.cancel()
        try:
            result, latency_ms = await task
            if execution.result is None:
                execution.result = result
                execution.latency_ms = latency_ms
        except asyncio.CancelledError:
            pass
        except Exception as exc:
            execution.result = AIAnalysisResult(
                used_ai=False,
                provider=self._ai_adapter.provider_name,
                error_reason=f"AI provider failed ({type(exc).__name__}).",
            )

    def _log_ai_metrics(self, execution: _AIExecution) -> None:
        result = execution.result
        verified_claims = (
            len(result.output.claims)
            if result is not None and result.output is not None
            else 0
        )
        dropped_claims = result.dropped_claims if result is not None else 0
        logger.info(
            "ai_scan_metrics",
            extra={
                "event": "ai_scan_metrics",
                "ai_used": bool(result and result.used_ai),
                "claims_returned": verified_claims + dropped_claims,
                "claims_verified": verified_claims,
                "claims_dropped": dropped_claims,
                "latency_ms": execution.latency_ms,
                "prompt_version": result.prompt_version if result is not None else "",
            },
        )

    async def _analyze_envelope(
        self,
        envelope: ContentEnvelope,
        ai_execution: _AIExecution,
    ) -> RiskReportResponse:
        """Execute Stage 3 full pipeline: INGEST -> EXTRACT -> CLASSIFY -> VERIFY -> AGGREGATE -> REPORT."""
        now = datetime.now(timezone.utc)
        scan_id = uuid4()

        checks_performed: list[str] = ["context_classification", "opportunity_extraction"]
        checks_not_performed: list[str] = []
        check_coverage: list[CheckCoverageDTO] = []
        limitations: list[str] = []

        # Preserve local-only prompt-defense behavior when no provider is configured.
        ai_result: AIAnalysisResult | None = None
        text_for_ai = (envelope.text_content or "").strip()
        if text_for_ai and not self._ai_adapter.is_configured:
            local_started = perf_counter()
            try:
                ai_result = await timed_await(
                    "ai_call",
                    self._ai_adapter.analyze_untrusted_text(
                        text=text_for_ai,
                        title=envelope.title,
                        timeout_seconds=self._ai_timeout_seconds,
                    ),
                )
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                ai_result = AIAnalysisResult(
                    used_ai=False,
                    provider=self._ai_adapter.provider_name,
                    error_reason=f"AI provider failed ({type(exc).__name__}).",
                )
            ai_execution.result = ai_result
            ai_execution.latency_ms = round((perf_counter() - local_started) * 1000, 1)

        if ai_execution.task is None:
            if not envelope.ai_consent:
                skip_detail = "AI analysis not enabled by user."
            elif not text_for_ai:
                skip_detail = "No text available for AI analysis."
            else:
                skip_detail = "AI provider unconfigured; deterministic mode active."
            checks_not_performed.append(f"ai_structured_extraction ({skip_detail})")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="ai_structured_extraction",
                    category="ai_extraction",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail=skip_detail,
                )
            )
            ai_execution.coverage_recorded = True

        # 2. Context Classification
        with timed_stage("context_classification"):
            classification = self._classifier.classify(envelope, ai_result=ai_result)
        if ai_execution.task is not None and classification.category == ContextCategory.UNKNOWN:
            ai_result = await self._resolve_ai_execution(
                ai_execution,
                checks_performed,
                checks_not_performed,
                check_coverage,
                limitations,
            )
            with timed_stage("context_classification"):
                classification = self._classifier.classify(envelope, ai_result=ai_result)
        check_coverage.append(
            CheckCoverageDTO(
                check_name="context_classification",
                category="content_analysis",
                status=CheckCoverageStatus.COMPLETED,
                applicable=True,
                detail=f"Classified as {classification.category.value}.",
            )
        )
        if classification.category == ContextCategory.UNKNOWN:
            unknown_cov = check_coverage + [
                CheckCoverageDTO(
                    check_name="opportunity_verification",
                    category="entity_verification",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=True,
                    detail="Insufficient text or URLs submitted.",
                ),
                CheckCoverageDTO(
                    check_name="url_threat_intelligence",
                    category="threat_intel",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=True,
                    detail="No inspectable URLs present.",
                ),
            ]
            with timed_stage("opportunity.policy_evaluation"):
                evaluation = self._risk_policy.evaluate(
                    findings=[],
                    coverage=CoverageTelemetry(
                        checks_performed=[],
                        checks_not_performed=["opportunity_verification", "url_threat_intelligence"],
                        critical_checks_failed=True,
                        extra_limitations=["Submitted content lacked sufficient text or URLs to inspect."],
                        context_category=classification.category,
                        is_recruitment_related=classification.is_recruitment_related,
                        check_coverage=unknown_cov,
                    ),
                )
            return RiskReportResponse(
                scan_id=scan_id,
                input_type=envelope.input_type,
                context_category=classification.category,
                classification=classification,
                status=evaluation.status,
                summary="Unable to verify submission due to missing or unreadable content.",
                findings=[],
                urls=[],
                checks_performed=evaluation.checks_performed,
                checks_not_performed=evaluation.checks_not_performed,
                check_coverage=evaluation.check_coverage,
                coverage_ratio=evaluation.coverage_ratio,
                confidence_limitations=evaluation.confidence_limitations,
                recommended_action=evaluation.recommended_action,
                checked_at=now,
            )

        # 3. Structured Entity & Claim Extraction
        with timed_stage("extraction"):
            extraction = self._extractor.extract(
                envelope,
                ai_result=ai_result,
                classification=classification,
            )
        check_coverage.append(
            CheckCoverageDTO(
                check_name="opportunity_extraction",
                category="content_analysis",
                status=CheckCoverageStatus.COMPLETED,
                applicable=True,
            )
        )

        # 4. Mandatory reuse of Stage 2 SharedUrlScanPipeline for extracted application URLs
        urls_to_scan = list(extraction.claims.application_urls[:_MAX_APPLICATION_URLS_TO_SCAN])
        url_executions: list[SingleUrlExecution] = []
        if urls_to_scan:
            with timed_stage("url_scans"):
                url_executions = list(
                    await asyncio.gather(
                        *(
                            self._url_pipeline.scan_single_url(
                                u,
                                raise_on_malformed=False,
                                claimed_company=extraction.claims.claimed_company,
                                claimed_domain=extraction.claims.claimed_company_domain,
                                context_is_hiring=bool(classification.is_recruitment_related),
                            )
                            for u in urls_to_scan
                        )
                    )
                )
            for idx, exec_res in enumerate(url_executions):
                for chk in exec_res.checks_performed:
                    label = f"url_pipeline:{chk}"
                    if label not in checks_performed:
                        checks_performed.append(label)
                for nchk in exec_res.checks_not_performed:
                    label = f"url_pipeline:{nchk}"
                    if label not in checks_not_performed:
                        checks_not_performed.append(label)
                check_coverage.extend(exec_res.check_coverage)
                if idx == 0:
                    limitations.extend(exec_res.limitations)
        else:
            checks_not_performed.append("url_pipeline (no application URLs found)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="url_pipeline",
                    category="url_normalization",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="No inspectable URLs found in submission.",
                )
            )

        scanned_url_dtos: list[UrlScanDTO] = []
        claimed_dom = (extraction.claims.claimed_company_domain or "").lower()
        for ex in url_executions:
            u_dto = ex.url_dto
            dest_dom = (u_dto.final_domain or u_dto.registrable_domain or "").lower()
            if (
                claimed_dom
                and dest_dom == claimed_dom
                and u_dto.destination_kind == "unknown_destination"
                and not u_dto.is_user_content_hosting
            ):
                u_dto = u_dto.model_copy(update={"destination_kind": "official_portal"})
            scanned_url_dtos.append(u_dto)

        # 5. Independent Organization & Recruiter Verification
        is_program_context = classification.category in {
            ContextCategory.REFERRAL_PROGRAM,
            ContextCategory.PAID_TRAINING_PROGRAM,
            ContextCategory.EDUCATIONAL_PROMOTION,
        }
        should_verify_company = (
            classification.is_recruitment_related
            or is_program_context
            or classification.category == ContextCategory.PHISHING_EMAIL
            or extraction.from_reply_to_mismatch
        )
        should_verify_recruiter = (
            classification.is_recruitment_related
            or classification.category == ContextCategory.PHISHING_EMAIL
            or extraction.from_reply_to_mismatch
        )

        company_verification: CompanyVerificationDTO | None = None
        recruiter_verification: RecruiterVerificationDTO | None = None
        if should_verify_company:
            company_verification = await timed_await(
                "company_verification",
                self._company_verifier.verify(
                    extraction,
                    scanned_urls=scanned_url_dtos,
                    is_recruitment=bool(classification.is_recruitment_related),
                ),
            )
            checks_performed.append("company_verification")
            limitations.extend(company_verification.limitations)
            comp_cov_status = (
                CheckCoverageStatus.COMPLETED
                if company_verification.status
                in {VerificationStatus.CORROBORATED, VerificationStatus.PARTIALLY_CORROBORATED, VerificationStatus.CONTRADICTED}
                else CheckCoverageStatus.UNAVAILABLE
            )
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="company_verification",
                    category="entity_verification",
                    status=comp_cov_status,
                    applicable=True,
                    detail=f"Organization status: {company_verification.status.value}.",
                )
            )
            if (
                company_verification.status == VerificationStatus.CORROBORATED
                and company_verification.official_website
                and not any(
                    rec.role == "verified_organization"
                    and rec.identifier == company_verification.official_website
                    for rec in extraction.claims.identity_records
                )
            ):
                extraction.claims.identity_records.append(
                    IdentityClaimDTO(
                        role="verified_organization",
                        identifier=company_verification.official_website,
                        display_name=company_verification.claimed_company,
                        provenance="company_dns_http_corroboration",
                        confidence="medium",
                        is_redacted=False,
                    )
                )
        else:
            checks_not_performed.append("company_verification (skipped; non-recruitment context)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="company_verification",
                    category="entity_verification",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="Skipped in non-recruitment context.",
                )
            )

        if should_verify_recruiter and company_verification is not None:
            recruiter_verification = await timed_await(
                "recruiter_verification",
                self._recruiter_verifier.verify(
                    extraction,
                    company_verification=company_verification,
                    scanned_urls=scanned_url_dtos,
                ),
            )
            checks_performed.append("recruiter_verification")
            limitations.extend(recruiter_verification.limitations)
            rec_cov_status = (
                CheckCoverageStatus.COMPLETED
                if recruiter_verification.status
                in {VerificationStatus.CORROBORATED, VerificationStatus.CONTRADICTED}
                else (
                    CheckCoverageStatus.PARTIAL
                    if recruiter_verification.status == VerificationStatus.UNVERIFIED
                    else CheckCoverageStatus.UNAVAILABLE
                )
            )
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="recruiter_verification",
                    category="entity_verification",
                    status=rec_cov_status,
                    applicable=True,
                    detail=f"Recruiter status: {recruiter_verification.status.value}.",
                )
            )
        else:
            checks_not_performed.append("recruiter_verification (skipped; no recruitment role claimed)")
            check_coverage.append(
                CheckCoverageDTO(
                    check_name="recruiter_verification",
                    category="entity_verification",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="Skipped when no recruitment role is claimed.",
                )
            )

        # 6. Opportunity Scam Signal Detection
        if ai_execution.task is not None and ai_result is None:
            ai_result = await self._resolve_ai_execution(
                ai_execution,
                checks_performed,
                checks_not_performed,
                check_coverage,
                limitations,
            )
            if ai_result is not None:
                classification = self._classifier.classify(envelope, ai_result=ai_result)
        if ai_execution.task is not None and ai_result is not None and ai_result.used_ai:
            with timed_stage("ai_extraction_merge"):
                extraction = self._extractor.extract(
                    envelope,
                    ai_result=ai_result,
                    classification=classification,
                )
        with timed_stage("opportunity_signal_rules"):
            opp_findings = self._signal_engine.evaluate(
                classification=classification,
                extraction=extraction,
                company_verification=company_verification,
                recruiter_verification=recruiter_verification,
                scanned_urls=scanned_url_dtos,
                ai_result=ai_result,
            )
        if self._ai_semantic_v2 and ai_result is not None and ai_result.used_ai:
            if ai_result.output is not None and ai_result.output.semantic_intent:
                limitations.append(
                    f"AI semantic intent: {ai_result.output.semantic_intent}"
                )
            post_offer_verified_onboarding = bool(extraction.claims.identity_data_requests) and all(
                req.process_stage == "post_offer_verified_onboarding"
                and req.proportionate
                and req.independently_verifiable
                for req in extraction.claims.identity_data_requests
            )
            opp_findings.extend(
                build_ai_claim_findings(
                    ai_result,
                    now,
                    post_offer_verified_onboarding=post_offer_verified_onboarding,
                )
            )
        checks_performed.append("opportunity_signal_rules")
        check_coverage.append(
            CheckCoverageDTO(
                check_name="opportunity_signal_rules",
                category="content_analysis",
                status=CheckCoverageStatus.COMPLETED,
                applicable=True,
            )
        )

        # 7. Merge URL findings + Opportunity findings and delegate final status to RiskPolicyEngine
        all_findings: list[FindingDTO] = list(opp_findings)
        for ex in url_executions:
            all_findings.extend(ex.findings)

        url_critical_failed = bool(url_executions) and all(ex.critical_failed for ex in url_executions)
        ambiguous_unverifiable = (
            classification.category in {ContextCategory.GENERAL_TEXT, ContextCategory.UNKNOWN}
            and not urls_to_scan
            and not all_findings
        )
        ambiguous_program_unverifiable = (
            is_program_context
            and not urls_to_scan
            and company_verification is not None
            and company_verification.status in {VerificationStatus.UNABLE_TO_VERIFY, VerificationStatus.UNVERIFIED}
            and not any(f.severity.value in {"critical", "high", "medium"} for f in all_findings)
        )

        # Mark critical_checks_failed when recruitment claims lack verifiable company & recruiter identity
        # (including third-party job boards/ATS URLs that do not corroborate the employer) and zero strong/moderate findings exist.
        recruitment_unverifiable = (
            classification.is_recruitment_related
            and company_verification is not None
            and recruiter_verification is not None
            and company_verification.status in {VerificationStatus.UNABLE_TO_VERIFY, VerificationStatus.UNVERIFIED}
            and recruiter_verification.status in {VerificationStatus.UNABLE_TO_VERIFY, VerificationStatus.UNVERIFIED}
            and not any(f.severity.value in {"critical", "high", "medium"} for f in all_findings)
        )

        critical_failed = (
            (url_critical_failed and not any(f.severity.value in {"critical", "high", "medium"} for f in all_findings))
            or ambiguous_unverifiable
            or ambiguous_program_unverifiable
            or recruitment_unverifiable
        )

        dedup_limitations = list(dict.fromkeys(limitations))
        with timed_stage("opportunity.policy_evaluation"):
            evaluation = self._risk_policy.evaluate(
                findings=all_findings,
                coverage=CoverageTelemetry(
                    checks_performed=list(dict.fromkeys(checks_performed)),
                    checks_not_performed=list(dict.fromkeys(checks_not_performed)),
                    critical_checks_failed=critical_failed,
                    extra_limitations=dedup_limitations,
                    context_category=classification.category,
                    is_recruitment_related=classification.is_recruitment_related,
                    check_coverage=check_coverage,
                ),
            )

        summary = self._build_summary(
            status=evaluation.status,
            category=classification.category,
            company_verification=company_verification,
            recruiter_verification=recruiter_verification,
            findings=evaluation.deduplicated_findings,
            ai_result=ai_result,
        )

        report = RiskReportResponse(
            scan_id=scan_id,
            input_type=envelope.input_type,
            context_category=classification.category,
            classification=classification,
            status=evaluation.status,
            summary=summary,
            claims=extraction.claims,
            company_verification=company_verification,
            recruiter_verification=recruiter_verification,
            findings=evaluation.deduplicated_findings,
            urls=scanned_url_dtos,
            checks_performed=evaluation.checks_performed,
            checks_not_performed=evaluation.checks_not_performed,
            check_coverage=evaluation.check_coverage,
            coverage_ratio=evaluation.coverage_ratio,
            confidence_limitations=evaluation.confidence_limitations,
            recommended_action=evaluation.recommended_action,
            checked_at=now,
        )

        if self._metadata_repo is not None:
            await timed_await(
                "opportunity.metadata_write",
                self._metadata_repo.save_metadata(
                    ScanMetadataRecord(
                        scan_id=str(scan_id),
                        input_type=envelope.input_type.value,
                        status=evaluation.status.value,
                        finding_codes=[f.signal_code for f in evaluation.deduplicated_findings],
                        checked_at=now.isoformat(),
                    )
                )
            )

        return report

    @staticmethod
    def _build_summary(
        *,
        status: RiskStatus,
        category: ContextCategory,
        company_verification: CompanyVerificationDTO | None,
        recruiter_verification: RecruiterVerificationDTO | None,
        findings: list[FindingDTO],
        ai_result: AIAnalysisResult | None,
    ) -> str:
        verification_note = ""
        if company_verification is not None and recruiter_verification is not None:
            verification_note = (
                f" (company: {company_verification.status.value}, "
                f"recruiter: {recruiter_verification.status.value})"
            )
        elif company_verification is not None:
            if company_verification.status == VerificationStatus.PARTIALLY_CORROBORATED:
                verification_note = " (organization domain partially corroborated; sender/program unverified)"
            else:
                verification_note = f" (organization: {company_verification.status.value})"

        if status == RiskStatus.KNOWN_MALICIOUS:
            return (
                f"Classified as {category.value}: threat intelligence confirmed a malicious URL "
                "associated with this submission."
            )
        if status == RiskStatus.HIGH_RISK_SUSPICIOUS:
            titles = "; ".join(f.title for f in findings[:2])
            return f"High-risk security or scam indicators detected ({titles})."
        if status == RiskStatus.NEEDS_VERIFICATION:
            titles = "; ".join(f.title for f in findings[:2])
            detail = f"{verification_note}; {titles}".strip("; ")
            return (
                f"Classified as {category.value}. Independent verification is needed"
                + (f" ({detail})." if detail else ".")
            )
        if status == RiskStatus.UNABLE_TO_VERIFY:
            return (
                f"Unable to verify sufficient identity, domain, or URL details for this {category.value} submission. "
                "Do not assume legitimacy."
            )
        base = (
            f"No known threat was detected within the checks completed for this {category.value} submission"
            f"{verification_note}. This is not a guarantee of safety."
        )
        if ai_result and ai_result.used_ai and ai_result.output and ai_result.output.evidence_summary:
            return f"{base} {ai_result.output.evidence_summary}"
        return base
