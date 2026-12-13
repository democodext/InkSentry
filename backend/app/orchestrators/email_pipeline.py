"""Stage 4 EmailAnalysisOrchestrator unifying EmailAuth + Opportunity + SharedUrlScanPipeline."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.core.pipeline_timing import timed_await, timed_pipeline, timed_stage
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.risk.policy import CoverageTelemetry, RiskPolicyEngine
from app.schemas.common import CheckCoverageStatus, VerificationStatus
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import (
    CheckCoverageDTO,
    EmailAttachmentMetaDTO,
    RiskReportResponse,
    VerificationAxisState,
)
from app.services.email_auth import EmailAuthenticationService
from app.storage.repositories import ScanMetadataRecord, ScanMetadataRepositoryPort


class EmailAnalysisOrchestrator:
    """Analyzes user-submitted or Gmail-retrieved emails via shared intelligence services."""

    def __init__(
        self,
        *,
        email_auth_service: EmailAuthenticationService,
        opportunity_orchestrator: OpportunityAnalysisOrchestrator,
        risk_policy: RiskPolicyEngine,
        metadata_repo: ScanMetadataRepositoryPort | None = None,
    ) -> None:
        self._email_auth = email_auth_service
        self._opportunity_orchestrator = opportunity_orchestrator
        self._risk_policy = risk_policy
        self._metadata_repo = metadata_repo

    @timed_pipeline("email")
    async def analyze_email(
        self,
        envelope: ContentEnvelope,
        *,
        attachments: list[EmailAttachmentMetaDTO] | None = None,
    ) -> RiskReportResponse:
        """Run email authentication, opportunity/phishing extraction, URL scanning, and RiskPolicyEngine."""
        auth_res, base_report = await asyncio.gather(
            timed_await(
                "email.authentication",
                self._email_auth.analyze(
                    sender_email=envelope.sender_email,
                    reply_to_email=envelope.reply_to_email,
                    raw_headers=envelope.raw_headers,
                    attachments=attachments,
                ),
            ),
            timed_await(
                "email.opportunity_pipeline",
                self._opportunity_orchestrator.analyze_envelope(envelope),
            ),
        )

        # Reuse Stage 3 OpportunityAnalysisOrchestrator (which reuses Stage 2 SharedUrlScanPipeline)
        combined_findings = list(base_report.findings) + list(auth_res.findings)
        checks_performed = list(dict.fromkeys(base_report.checks_performed + auth_res.checks_performed))
        checks_not_performed = list(
            dict.fromkeys(base_report.checks_not_performed + auth_res.checks_not_performed)
        )
        limitations = list(dict.fromkeys(base_report.confidence_limitations + auth_res.limitations))

        email_cov: list[CheckCoverageDTO] = list(base_report.check_coverage)
        header_done = "email_authentication_results_header" in auth_res.checks_performed
        email_cov.append(
            CheckCoverageDTO(
                check_name="email_authentication_results_header",
                category="email_authentication",
                status=CheckCoverageStatus.COMPLETED if header_done else CheckCoverageStatus.UNAVAILABLE,
                applicable=True,
                detail=None if header_done else "Authentication-Results header not supplied.",
            )
        )
        if "dns_spf_dmarc_policy_check" in auth_res.checks_performed:
            dns_failed = any(u.startswith(("dns_spf_txt:", "dns_dmarc_txt:")) for u in auth_res.summary.unavailable_checks)
            email_cov.append(
                CheckCoverageDTO(
                    check_name="dns_spf_dmarc_policy_check",
                    category="email_authentication",
                    status=CheckCoverageStatus.PARTIAL if dns_failed else CheckCoverageStatus.COMPLETED,
                    applicable=True,
                )
            )
        else:
            email_cov.append(
                CheckCoverageDTO(
                    check_name="dns_spf_dmarc_policy_check",
                    category="email_authentication",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="No sender domain available for DNS TXT policy check.",
                )
            )
        if attachments:
            email_cov.append(
                CheckCoverageDTO(
                    check_name="email_attachment_metadata_check",
                    category="email_authentication",
                    status=CheckCoverageStatus.COMPLETED,
                    applicable=True,
                )
            )

        # Re-evaluate final RiskStatus deterministically with merged findings via RiskPolicyEngine
        with timed_stage("email.policy_evaluation"):
            evaluation = self._risk_policy.evaluate(
                findings=combined_findings,
                coverage=CoverageTelemetry(
                    checks_performed=checks_performed,
                    checks_not_performed=checks_not_performed,
                    critical_checks_failed=False,
                    extra_limitations=limitations,
                    context_category=base_report.context_category,
                    is_recruitment_related=(
                        base_report.classification.is_recruitment_related
                        if base_report.classification is not None
                        else None
                    ),
                    check_coverage=email_cov,
                ),
            )

        updated_summary = base_report.summary
        if evaluation.status != base_report.status:
            titles = "; ".join(f.title for f in evaluation.deduplicated_findings[:2])
            updated_summary = f"Email analysis status '{evaluation.status.value}': {titles}."

        updated_company = base_report.company_verification
        if updated_company is not None and updated_company.verification_breakdown is not None:
            bd = updated_company.verification_breakdown
            spf = auth_res.summary.spf_header_result
            dkim = auth_res.summary.dkim_header_result
            dmarc = auth_res.summary.dmarc_header_result
            sender_dom_auth: VerificationAxisState = "unavailable"
            if "fail" in {spf, dkim, dmarc}:
                sender_dom_auth = "contradicted"
            elif dkim == "pass" or spf == "pass":
                sender_dom_auth = "verified"

            msg_auth = bd.message_sender_authorized
            if auth_res.summary.from_reply_to_mismatch:
                msg_auth = "contradicted"
            elif (
                sender_dom_auth == "verified"
                and updated_company.status == VerificationStatus.CORROBORATED
                and auth_res.summary.from_domain
                and base_report.claims.claimed_company_domain
                and auth_res.summary.from_domain.endswith(base_report.claims.claimed_company_domain)
                and not any(
                    rec.role in {"outer_sender", "sender"} and rec.identifier and rec.identifier.split("@", 1)[-1].lower() in {"gmail.com", "yahoo.com", "outlook.com", "hotmail.com"}
                    for rec in base_report.claims.identity_records
                )
            ):
                msg_auth = "verified"

            updated_company = updated_company.model_copy(
                update={
                    "verification_breakdown": bd.model_copy(
                        update={
                            "sender_domain_authenticated": sender_dom_auth,
                            "message_sender_authorized": msg_auth,
                        }
                    )
                }
            )

        now = datetime.now(timezone.utc)
        final_report = base_report.model_copy(
            update={
                "status": evaluation.status,
                "summary": updated_summary,
                "company_verification": updated_company,
                "email_auth": auth_res.summary,
                "findings": evaluation.deduplicated_findings,
                "checks_performed": evaluation.checks_performed,
                "checks_not_performed": evaluation.checks_not_performed,
                "check_coverage": evaluation.check_coverage,
                "coverage_ratio": evaluation.coverage_ratio,
                "confidence_limitations": evaluation.confidence_limitations,
                "recommended_action": evaluation.recommended_action,
                "checked_at": now,
            }
        )

        if self._metadata_repo is not None:
            await timed_await(
                "email.metadata_write",
                self._metadata_repo.save_metadata(
                    ScanMetadataRecord(
                        scan_id=str(final_report.scan_id),
                        input_type=envelope.input_type.value,
                        status=final_report.status.value,
                        finding_codes=[f.signal_code for f in final_report.findings],
                        checked_at=now.isoformat(),
                    )
                )
            )

        return final_report
