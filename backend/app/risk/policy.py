"""Deterministic Risk Policy Engine operating on the Evidence Ledger.

Implements the five-tier risk policy with correlation-group deduplication so
correlated signals are never double-counted, and ensures NO KNOWN THREAT DETECTED
never claims guaranteed safety.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    RiskStatus,
    Severity,
    SourceType,
)
from app.schemas.responses import CheckCoverageDTO, FindingDTO

_STRENGTH_RANK: dict[EvidenceStrength, int] = {
    EvidenceStrength.WEAK: 1,
    EvidenceStrength.MODERATE: 2,
    EvidenceStrength.STRONG: 3,
}

_SEVERITY_RANK: dict[Severity, int] = {
    Severity.INFO: 0,
    Severity.LOW: 1,
    Severity.MEDIUM: 2,
    Severity.HIGH: 3,
    Severity.CRITICAL: 4,
}


@dataclass(frozen=True, slots=True)
class PolicyEvaluation:
    """Deterministic risk classification result with explicit coverage and limitations."""

    status: RiskStatus
    deduplicated_findings: list[FindingDTO]
    checks_performed: list[str]
    checks_not_performed: list[str]
    confidence_limitations: list[str]
    recommended_action: str
    check_coverage: list[CheckCoverageDTO] = field(default_factory=list)
    coverage_ratio: float | None = None


@dataclass(frozen=True, slots=True)
class CoverageTelemetry:
    """Tracks which verification checks ran vs. were skipped/unavailable/failed."""

    checks_performed: list[str] = field(default_factory=list)
    checks_not_performed: list[str] = field(default_factory=list)
    critical_checks_failed: bool = False
    extra_limitations: list[str] = field(default_factory=list)
    context_category: ContextCategory | None = None
    is_recruitment_related: bool | None = None
    check_coverage: list[CheckCoverageDTO] = field(default_factory=list)


_COVERAGE_SCORE: dict[CheckCoverageStatus, float] = {
    CheckCoverageStatus.COMPLETED: 1.0,
    CheckCoverageStatus.PARTIAL: 0.5,
    CheckCoverageStatus.UNAVAILABLE: 0.0,
    CheckCoverageStatus.FAILED: 0.0,
    CheckCoverageStatus.SKIPPED: 0.0,
}

_STATUS_WORST_RANK: dict[CheckCoverageStatus, int] = {
    CheckCoverageStatus.COMPLETED: 0,
    CheckCoverageStatus.PARTIAL: 1,
    CheckCoverageStatus.SKIPPED: 2,
    CheckCoverageStatus.UNAVAILABLE: 3,
    CheckCoverageStatus.FAILED: 4,
}


def merge_check_coverage(entries: list[CheckCoverageDTO]) -> list[CheckCoverageDTO]:
    """Deduplicate CheckCoverageDTO entries by (check_name, category) preserving conservative status."""
    merged: dict[tuple[str, str], CheckCoverageDTO] = {}
    for entry in entries:
        key = (entry.check_name, entry.category)
        existing = merged.get(key)
        if existing is None:
            merged[key] = entry
            continue
        if existing.status == entry.status:
            merged[key] = existing.model_copy(
                update={
                    "applicable": existing.applicable or entry.applicable,
                    "detail": existing.detail or entry.detail,
                }
            )
        elif (existing.status == CheckCoverageStatus.COMPLETED and entry.status != CheckCoverageStatus.COMPLETED) or (
            entry.status == CheckCoverageStatus.COMPLETED and existing.status != CheckCoverageStatus.COMPLETED
        ):
            # Mixed across multiple URLs/sub-checks -> PARTIAL
            merged[key] = existing.model_copy(
                update={
                    "status": CheckCoverageStatus.PARTIAL,
                    "applicable": existing.applicable or entry.applicable,
                    "detail": entry.detail or existing.detail,
                }
            )
        elif _STATUS_WORST_RANK[entry.status] > _STATUS_WORST_RANK[existing.status]:
            merged[key] = entry.model_copy(
                update={"applicable": existing.applicable or entry.applicable}
            )
    return list(merged.values())


def compute_coverage_ratio(entries: list[CheckCoverageDTO]) -> float | None:
    """Compute completed ratio over applicable checks (returns None when no applicable checks exist)."""
    applicable = [e for e in entries if e.applicable]
    if not applicable:
        return None
    score = sum(_COVERAGE_SCORE[e.status] for e in applicable)
    return round(score / len(applicable), 4)


def deduplicate_correlated_findings(findings: list[FindingDTO]) -> list[FindingDTO]:
    """Select the strongest representative per correlation_group to prevent double-counting.

    Findings with correlation_group == 'ungrouped' are treated as independent by
    signal_code; grouped findings collapse to a single scoring entry per group.
    """
    best_by_group: dict[str, FindingDTO] = {}
    for finding in findings:
        group_key = (
            f"ungrouped:{finding.signal_code}"
            if finding.correlation_group == "ungrouped"
            else finding.correlation_group
        )
        current = best_by_group.get(group_key)
        if current is None:
            best_by_group[group_key] = finding
            continue

        candidate_rank = (_STRENGTH_RANK[finding.evidence_strength], _SEVERITY_RANK[finding.severity])
        current_rank = (_STRENGTH_RANK[current.evidence_strength], _SEVERITY_RANK[current.severity])
        if candidate_rank > current_rank or (
            candidate_rank == current_rank
            and current.source_type == SourceType.AI_EXTRACTOR
            and finding.source_type != SourceType.AI_EXTRACTOR
        ):
            best_by_group[group_key] = finding

    return list(best_by_group.values())


class RiskPolicyEngine:
    """Deterministic policy owner for inkSentry's five-tier risk statuses."""

    def evaluate(
        self,
        findings: list[FindingDTO],
        coverage: CoverageTelemetry,
    ) -> PolicyEvaluation:
        """Compute RiskStatus strictly from deduplicated evidence and check coverage."""
        deduped = deduplicate_correlated_findings(findings)
        risk_findings = [
            f
            for f in deduped
            if f.coverage in {CheckCoverageStatus.COMPLETED, CheckCoverageStatus.PARTIAL}
            and f.severity != Severity.INFO
        ]

        limitations = list(coverage.extra_limitations)

        # Rule 1: Direct authoritative threat-intelligence match -> KNOWN MALICIOUS
        has_malicious_ti = any(
            f.source_type == SourceType.THREAT_INTEL
            and f.evidence_strength == EvidenceStrength.STRONG
            and f.severity in {Severity.CRITICAL, Severity.HIGH}
            for f in risk_findings
        )
        if has_malicious_ti:
            return self._build_evaluation(RiskStatus.KNOWN_MALICIOUS, deduped, coverage, limitations)

        # Rule 2: Strong deterministic/impersonation signal OR >= 2 independent Moderate signals
        strong_risks = [
            f for f in risk_findings if f.evidence_strength == EvidenceStrength.STRONG
        ]
        moderate_risks = [
            f for f in risk_findings if f.evidence_strength == EvidenceStrength.MODERATE
        ]
        weak_risks = [
            f for f in risk_findings if f.evidence_strength == EvidenceStrength.WEAK
        ]

        non_ai_strong = any(
            f.source_type != SourceType.AI_EXTRACTOR
            for f in strong_risks
        )
        non_ai_moderate = any(
            f.source_type != SourceType.AI_EXTRACTOR
            for f in moderate_risks
        )
        has_moderate_pair_with_non_ai = len(moderate_risks) >= 2 and non_ai_moderate

        if non_ai_strong or has_moderate_pair_with_non_ai:
            return self._build_evaluation(RiskStatus.HIGH_RISK_SUSPICIOUS, deduped, coverage, limitations)
        if strong_risks or len(moderate_risks) >= 2:
            return self._build_evaluation(RiskStatus.NEEDS_VERIFICATION, deduped, coverage, limitations)

        # Rule 3: Single Moderate signal OR >= 2 independent Weak signals -> NEEDS VERIFICATION
        if len(moderate_risks) == 1 or len(weak_risks) >= 2:
            return self._build_evaluation(RiskStatus.NEEDS_VERIFICATION, deduped, coverage, limitations)

        # Rule 4: Critical checks failed/unavailable or insufficient checks ran -> UNABLE TO VERIFY
        if coverage.critical_checks_failed or not coverage.checks_performed:
            if "Verification coverage was incomplete or upstream providers were unavailable." not in limitations:
                limitations.append(
                    "Verification coverage was incomplete or upstream providers were unavailable."
                )
            return self._build_evaluation(RiskStatus.UNABLE_TO_VERIFY, deduped, coverage, limitations)

        # Rule 5: Checks succeeded with no risk findings -> NO KNOWN THREAT DETECTED (never SAFE)
        no_threat_disclaimer = (
            "No known threat was detected within the checks completed; "
            "this is not a guarantee of safety or legitimacy."
        )
        if no_threat_disclaimer not in limitations:
            limitations.append(no_threat_disclaimer)

        return self._build_evaluation(RiskStatus.NO_KNOWN_THREAT_DETECTED, deduped, coverage, limitations)

    def _build_evaluation(
        self,
        status: RiskStatus,
        deduped: list[FindingDTO],
        coverage: CoverageTelemetry,
        limitations: list[str],
    ) -> PolicyEvaluation:
        merged_cov = merge_check_coverage(list(coverage.check_coverage))
        if merged_cov:
            merged_cov = merge_check_coverage(
                merged_cov
                + [
                    CheckCoverageDTO(
                        check_name="risk_policy_evaluation",
                        category="policy_engine",
                        status=CheckCoverageStatus.COMPLETED,
                        applicable=True,
                        detail=f"Deterministic policy verdict: {status.value}",
                    )
                ]
            )
        return PolicyEvaluation(
            status=status,
            deduplicated_findings=deduped,
            checks_performed=list(coverage.checks_performed),
            checks_not_performed=list(coverage.checks_not_performed),
            confidence_limitations=limitations,
            recommended_action=self._build_recommended_action(status, coverage),
            check_coverage=merged_cov,
            coverage_ratio=compute_coverage_ratio(merged_cov),
        )

    @staticmethod
    def _build_recommended_action(status: RiskStatus, coverage: CoverageTelemetry) -> str:
        category = coverage.context_category
        is_recruitment = bool(coverage.is_recruitment_related) or category in {
            ContextCategory.JOB_OPPORTUNITY,
            ContextCategory.INTERNSHIP_OPPORTUNITY,
            ContextCategory.RECRUITMENT_MESSAGE,
        }

        if status == RiskStatus.KNOWN_MALICIOUS:
            return (
                "Do not open this link, download attachments, pay fees, or share credentials. "
                "Confirmed malicious indicators were matched by threat intelligence."
            )

        if status == RiskStatus.HIGH_RISK_SUSPICIOUS:
            if category == ContextCategory.PHISHING_EMAIL:
                return (
                    "Treat this message as a potential phishing attempt. Do not click embedded links, "
                    "enter passwords, or share OTPs; check your account directly via the official website or app."
                )
            if category in {
                ContextCategory.REFERRAL_PROGRAM,
                ContextCategory.PAID_TRAINING_PROGRAM,
                ContextCategory.EDUCATIONAL_PROMOTION,
            }:
                return (
                    "Do not pay registration fees until the organization, payment beneficiary, "
                    "and refund policy are independently verified."
                )
            if is_recruitment:
                return (
                    "Treat this opportunity as suspicious. Do not pay any registration or training fee, "
                    "do not share OTPs or sensitive documents, and verify directly via the official company domain."
                )
            return (
                "Treat this content as suspicious. Do not share OTPs, passwords, or payment details, "
                "and verify the sender or destination independently through an official website."
            )

        if status == RiskStatus.NEEDS_VERIFICATION:
            if category == ContextCategory.EVENT_CONFIRMATION:
                return (
                    "Some details in this event confirmation could not be verified. "
                    "Confirm your booking directly through the event organizer's or ticketing platform's official app or website."
                )
            if category == ContextCategory.TRANSACTIONAL_EMAIL:
                return (
                    "Some details in this transactional notice warrant caution. "
                    "Check your order or account activity directly through the merchant's official website or app."
                )
            if category == ContextCategory.PHISHING_EMAIL:
                return (
                    "Potential phishing indicators were detected. Do not act on urgent links; "
                    "verify your account status directly through the service's official website."
                )
            if category in {
                ContextCategory.REFERRAL_PROGRAM,
                ContextCategory.PAID_TRAINING_PROGRAM,
                ContextCategory.EDUCATIONAL_PROMOTION,
            }:
                return (
                    "Some organizer, fee, or refundability details in this program promotion require verification. "
                    "Confirm the training provider's official domain, curriculum, and written refund policy before paying fees."
                )
            if category in {ContextCategory.NEWSLETTER, ContextCategory.MARKETING_MESSAGE}:
                return (
                    "Some links or sender details could not be verified. "
                    "Navigate directly to the brand's official website rather than relying on promotional links."
                )
            if is_recruitment:
                return (
                    "Key company or recruiter details could not be confirmed. "
                    "Independently verify the recruiter via the organization's official website and never pay upfront fees."
                )
            if category == ContextCategory.URL:
                return (
                    "Some URL, domain, or redirect signals warrant caution. "
                    "Verify the destination domain carefully before entering credentials or personal details."
                )
            return (
                "Some sender, domain, or link signals could not be fully confirmed. "
                "Verify the source through an official channel before sharing sensitive information."
            )

        if status == RiskStatus.UNABLE_TO_VERIFY:
            if category == ContextCategory.EVENT_CONFIRMATION:
                return (
                    "Automated checks could not verify all details of this booking confirmation. "
                    "Confirm event details directly in the organizer's official app or ticketing account if unsure."
                )
            if category in {
                ContextCategory.REFERRAL_PROGRAM,
                ContextCategory.PAID_TRAINING_PROGRAM,
                ContextCategory.EDUCATIONAL_PROMOTION,
            }:
                return (
                    "Automated checks could not verify this program organizer or destination link completely. "
                    "Confirm the organizer's official website and refund policy independently before registering or paying."
                )
            if category in {ContextCategory.NEWSLETTER, ContextCategory.MARKETING_MESSAGE}:
                return (
                    "Automated checks could not complete full link or sender verification. "
                    "Visit the sender's official site directly rather than clicking unverified links."
                )
            if is_recruitment:
                return (
                    "Verification could not confirm this opportunity's company, recruiter, or application link. "
                    "Independently verify the employer on its official website and never pay upfront fees."
                )
            return (
                "Automated verification could not complete sufficient checks. "
                "Exercise caution and confirm the source independently before acting on links or requests."
            )

        # RiskStatus.NO_KNOWN_THREAT_DETECTED
        def _has_incomplete_verification(checks_not_performed: list[str]) -> bool:
            for item in checks_not_performed:
                low = item.strip().lower()
                if not low:
                    continue
                if (
                    low.startswith("ai_structured_extraction")
                    or "skipped; non-recruitment" in low
                    or "skipped; no recruitment" in low
                    or "no application urls found" in low
                ):
                    continue
                return True
            return False

        partial_suffix = (
            " Some verification checks were not completed, so confirm unfamiliar details independently."
            if _has_incomplete_verification(coverage.checks_not_performed)
            else ""
        )

        if category == ContextCategory.EVENT_CONFIRMATION:
            return (
                "No known threats were detected in the completed checks. If anything looks unexpected, "
                "verify your event or booking details directly through the organizer's official channel."
                + partial_suffix
            )
        if category == ContextCategory.TRANSACTIONAL_EMAIL:
            return (
                "No known threats were detected in the completed checks. "
                "Confirm order, billing, or delivery details directly in your official merchant account if needed."
                + partial_suffix
            )
        if category == ContextCategory.NEWSLETTER:
            return (
                "No known threats were detected in the completed checks. "
                "When opening newsletter links, ensure the destination URL matches the expected publisher."
                + partial_suffix
            )
        if category == ContextCategory.MARKETING_MESSAGE:
            return (
                "No known threats were detected in the completed checks. "
                "Verify promotional offers directly on the merchant's official website before purchasing."
                + partial_suffix
            )
        if category in {
            ContextCategory.REFERRAL_PROGRAM,
            ContextCategory.PAID_TRAINING_PROGRAM,
            ContextCategory.EDUCATIONAL_PROMOTION,
        }:
            return (
                "No known threats were detected in the completed checks. Review the training organizer's official "
                "website, curriculum, and refund policy before paying registration or program fees."
                + partial_suffix
            )
        if category == ContextCategory.EMAIL_INBOX:
            return (
                "No known threats were detected for this webmail view. "
                "Open a specific message to inspect its sender and links."
                + partial_suffix
            )
        if is_recruitment:
            return (
                "No known threats were detected in the completed checks, "
                "but still confirm official company domains and never pay upfront internship or recruitment fees."
                + partial_suffix
            )
        if category == ContextCategory.EMAIL:
            return (
                "No known threats were detected in the completed checks. "
                "Remain cautious of unexpected requests for credentials, payments, or external logins."
                + partial_suffix
            )
        return (
            "No known threats were detected in the completed checks. "
            "Confirm unfamiliar destination domains before entering credentials or personal information."
            + partial_suffix
        )
