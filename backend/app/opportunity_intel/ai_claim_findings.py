"""Map verified AI semantic claims to capped evidence findings."""

from __future__ import annotations

from datetime import datetime

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.ai_contracts import AIClaim, AIClaimType
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO


MONEY_CLAIM_TYPES = frozenset(
    {
        AIClaimType.FEE_DEMAND,
        AIClaimType.TASK_PAYMENT_DEMAND,
        AIClaimType.WITHDRAWAL_FEE,
        AIClaimType.EQUIPMENT_PURCHASE_DEMAND,
        AIClaimType.CHEQUE_OVERPAYMENT_REFUND,
        AIClaimType.TASK_EARNINGS_PROMISE,
    }
)

CLAIM_MAPPING: dict[AIClaimType, tuple[str, str, str]] = {
    AIClaimType.FEE_DEMAND: ("OPP_AI_FEE_DEMAND", "financial_fee_demand", "AI-assisted fee demand"),
    AIClaimType.EQUIPMENT_PURCHASE_DEMAND: ("OPP_AI_FEE_DEMAND", "financial_fee_demand", "AI-assisted equipment purchase demand"),
    AIClaimType.CHEQUE_OVERPAYMENT_REFUND: ("OPP_AI_FEE_DEMAND", "financial_fee_demand", "AI-assisted cheque overpayment/refund demand"),
    AIClaimType.TASK_PAYMENT_DEMAND: ("OPP_AI_TASK_SCAM_CUE", "task_scam_manipulation", "AI-assisted task-payment cue"),
    AIClaimType.WITHDRAWAL_FEE: ("OPP_AI_TASK_SCAM_CUE", "task_scam_manipulation", "AI-assisted withdrawal-fee cue"),
    AIClaimType.TASK_EARNINGS_PROMISE: ("OPP_AI_TASK_SCAM_CUE", "task_scam_manipulation", "AI-assisted task earnings promise"),
    AIClaimType.IDENTITY_DOC_REQUEST: ("OPP_AI_SENSITIVE_REQUEST", "credential_privacy_risk", "AI-assisted identity-document request"),
    AIClaimType.CREDENTIAL_REQUEST: ("OPP_AI_SENSITIVE_REQUEST", "credential_privacy_risk", "AI-assisted credential request"),
    AIClaimType.GUARANTEED_OUTCOME: ("OPP_AI_PRESSURE_CUE", "recruitment_manipulation", "AI-assisted guaranteed-outcome claim"),
    AIClaimType.URGENCY_PRESSURE: ("OPP_AI_PRESSURE_CUE", "recruitment_manipulation", "AI-assisted urgency-pressure cue"),
    AIClaimType.OFF_PLATFORM_CONTACT: ("OPP_AI_OFF_PLATFORM", "recruiter_identity", "AI-assisted off-platform contact"),
    AIClaimType.IMPERSONATION_CLAIM: ("OPP_AI_IMPERSONATION_CLAIM", "domain_impersonation", "AI-assisted impersonation claim"),
}


def _strength(claim: AIClaim) -> EvidenceStrength:
    if claim.claim_type in {AIClaimType.OFF_PLATFORM_CONTACT, AIClaimType.IMPERSONATION_CLAIM}:
        return EvidenceStrength.WEAK
    if claim.confidence in {"medium", "high"}:
        if claim.claim_type in MONEY_CLAIM_TYPES:
            return EvidenceStrength.MODERATE if claim.money_direction == "from_applicant" else EvidenceStrength.WEAK
        return EvidenceStrength.MODERATE
    return EvidenceStrength.WEAK


def build_ai_claim_findings(
    ai_result: AIAnalysisResult | None,
    now: datetime,
    *,
    post_offer_verified_onboarding: bool = False,
) -> list[FindingDTO]:
    """Build capped findings from verified AI claims; no unverified claims are trusted."""

    if ai_result is None or not ai_result.used_ai or ai_result.output is None:
        return []

    grouped: dict[str, list[tuple[AIClaim, str, str]]] = {}
    for claim in ai_result.output.claims:
        mapping = CLAIM_MAPPING.get(claim.claim_type)
        if mapping is None:
            continue
        signal_code, correlation_group, title = mapping

        if claim.claim_type in MONEY_CLAIM_TYPES:
            if claim.money_direction in {"to_applicant", "unclear"} or claim.money_direction is None:
                continue
        if (
            claim.claim_type == AIClaimType.IDENTITY_DOC_REQUEST
            and post_offer_verified_onboarding
        ):
            continue

        grouped.setdefault(signal_code, []).append((claim, correlation_group, title))

    findings: list[FindingDTO] = []
    prompt_version = ai_result.prompt_version or "sem-v2.1"

    for signal_code, entries in grouped.items():
        strongest = max(
            entries,
            key=lambda item: (
                1 if _strength(item[0]) == EvidenceStrength.MODERATE else 0,
                {"high": 3, "medium": 2, "low": 1}[item[0].confidence],
            ),
        )
        claim, correlation_group, title = strongest
        quote = claim.evidence_quote.strip()[:200]
        count = len(entries)
        count_suffix = f" across {count} claims" if count > 1 else ""
        description = (
            f'{title} detected by AI-assisted reading{count_suffix}. '
            f'Verbatim evidence: "{quote}"'
        )

        findings.append(
            FindingDTO(
                signal_code=signal_code,
                title=f"{title} (detected by AI-assisted reading)",
                description=description,
                severity=Severity.MEDIUM,
                evidence_strength=_strength(claim),
                source_type=SourceType.AI_EXTRACTOR,
                source_reference=f"ai:{prompt_version}",
                observed_at=now,
                checked_at=now,
                method="ai_structured",
                coverage=CheckCoverageStatus.COMPLETED,
                correlation_group=correlation_group,
                recommended_action=(
                    "Treat this AI-derived cue as supporting evidence only; "
                    "verify independently before taking action."
                ),
            )
        )

    return findings
