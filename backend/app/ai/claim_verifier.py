"""Verifier for AI claims: evidence quotes must exist in the exact scrubbed text."""

from __future__ import annotations

import re
import unicodedata

from app.schemas.ai_contracts import AIClaim, AIClaimType


MONEY_CLAIM_TYPES = frozenset(
    {
        AIClaimType.FEE_DEMAND,
        AIClaimType.TASK_PAYMENT_DEMAND,
        AIClaimType.WITHDRAWAL_FEE,
        AIClaimType.EQUIPMENT_PURCHASE_DEMAND,
        AIClaimType.CHEQUE_OVERPAYMENT_REFUND,
    }
)

_CURRENCY_RE = re.compile(
    r"(?:₹|rs\.?|inr|usd|\$|eur|€|gbp|£|\b\d[\d,]*(?:\.\d+)?)",
    re.I,
)
_FEE_NOUN_RE = re.compile(
    r"\b(?:fee|fees|charge|charges|deposit|contribution|purchase|payment|"
    r"recharge|refund|withdrawal|tax|tds|kit|cheque|check)\b",
    re.I,
)


def normalize_evidence_text(value: str) -> str:
    """Normalize text for a quote-substring check without changing provider input."""

    normalized = unicodedata.normalize("NFKC", value)
    normalized = normalized.translate(str.maketrans({"“": '"', "”": '"', "‘": "'", "’": "'"}))
    normalized = normalized.casefold()
    return " ".join(normalized.split())


def verify_claims(
    claims: list[AIClaim],
    scrubbed_text: str,
) -> tuple[list[AIClaim], int]:
    """Return claims backed by exact scrubbed-text evidence and a dropped count."""

    normalized_text = normalize_evidence_text(scrubbed_text)
    verified: list[AIClaim] = []
    dropped = 0

    for claim in claims:
        normalized_quote = normalize_evidence_text(claim.evidence_quote)
        if len(normalized_quote) < 8 or normalized_quote not in normalized_text:
            dropped += 1
            continue

        if claim.claim_type in MONEY_CLAIM_TYPES:
            candidates = [claim.evidence_quote]
            if claim.amount_text:
                candidates.append(claim.amount_text)

            marker_found = False
            for candidate in candidates:
                normalized_candidate = normalize_evidence_text(candidate)
                if _CURRENCY_RE.search(normalized_candidate) or _FEE_NOUN_RE.search(normalized_candidate):
                    marker_found = True
                    break
            if not marker_found:
                dropped += 1
                continue
            if claim.amount_text:
                normalized_amount = normalize_evidence_text(claim.amount_text)
                if len(normalized_amount) >= 2 and normalized_amount not in normalized_text:
                    dropped += 1
                    continue

        verified.append(claim)

    return verified, dropped
