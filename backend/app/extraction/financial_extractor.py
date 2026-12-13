"""Clause-level, example-aware, amount-anchored FinancialClaimExtractor."""

from __future__ import annotations

import re

from app.schemas.common import EvidenceStrength
from app.schemas.responses import FinancialClaimDTO, FinancialClaimType

_CLAUSE_SPLIT_RE = re.compile(r"[\r\n]+|(?<=[.!?])\s+|(?:\s+[|•]\s+)")
_SUBCLAUSE_DELIM_RE = re.compile(r"[.;,\n]+|\s+-\s+|\s+–\s+|\s+—\s+|\(|\)|\s+or\s+|\s+/\s+")

_AMOUNT_RE = re.compile(
    r"(?i)(?P<prefix>Rs\.?|INR|USD|\$|EUR|€|GBP|£|₹)\s*(?P<num>\d[\d,]*(?:\.\d+)?)"
    r"|(?P<lpa>\d+(?:\.\d+)?)\s*LPA\b"
)

_REFERRAL_DOC_CONTEXT_RE = re.compile(
    r"(?i)\b(?:referral\s+(?:program|campaign|reward|bonus|payout|link|code)|"
    r"refer\s+(?:a\s+friend|your\s+friends|peers?|someone)|"
    r"per\s+successful\s+(?:referral|enrol(?:l)?ment)|for\s+(?:every|each)\s+(?:successful\s+)?referral)\b"
)

_INBOUND_USER_PAYOUT_RE = re.compile(
    r"(?i)\b(?:pays?\s+you|paid\s+to\s+you|pay\s+out\s+to\s+you|gives?\s+you|credits?\s+you|rewards?\s+you|"
    r"you\s+(?:will\s+|can\s+)?(?:earn|get|receive|win)|cashback)\b"
)

_REFERRAL_REWARD_RE = re.compile(
    r"(?i)\b(?:referral\s+(?:reward|bonus|payout|incentive|earning)|"
    r"(?:earn|get|receive|win)\s+.{0,40}\b(?:per\s+(?:successful\s+)?(?:referral|enrol(?:l)?ment)|for\s+(?:every|each)\s+(?:successful\s+)?referral|referral)|"
    r"(?:pays?\s+you|gives?\s+you|credits?\s+you|rewards?\s+you)\s+.{0,45}\b(?:₹|rs\.?|inr|\$|€|£|\d)|"
    r"refer\s+(?:a\s+friend|your\s+friends|peers?|someone)\s+.{0,45}\b(?:earn|get|reward|bonus|pay))\b"
)
_COMMISSION_RE = re.compile(r"(?i)\bcommission(?:[- ]only|[- ]based|\s+per\s+(?:sale|enrol(?:l)?ment|referral))?\b")
_STIPEND_RE = re.compile(r"(?i)\bstipend\b")
_SALARY_RE = re.compile(r"(?i)\b(?:salary|ctc|lpa|base\s+pay|monthly\s+pay|package|remuneration)\b")
_PROGRAM_FEE_RE = re.compile(
    r"(?i)\b(?:(?:total|full|complete|entire|one[- ]time|lump[- ]?sum)[- ]+(?:program\s+|course\s+|tuition\s+)?"
    r"(?:fee|fees|payment|cost|price|amount|option)|"
    r"full[- ]payment(?:\s+(?:option|plan))?|"
    r"(?:program|course|tuition|bootcamp|cohort)\s+(?:fee|fees|cost|price|charges?)|"
    r"pay\s+.{0,25}\bin\s+full)\b"
)
_TRAINING_FEE_RE = re.compile(
    r"(?i)\b(?:training|certification|upskilling|workshop|coaching|kit|study\s+material|onboarding(?:\s+contribution)?)\s+"
    r"(?:fee|fees|cost|charge|charges|purchase|contribution)s?\b"
    r"|\b(?:buy(?:ing)?|purchase)\b.{0,25}\b(?:starter|training|onboarding|study|mandated|mandatory)\s+(?:kit|material|materials|modules?|software)\b"
)
_REGISTRATION_FEE_RE = re.compile(
    r"(?i)\b(?:registration|enrol(?:l)?ment|admission|joining)\s+(?:fee|fees|payment|charge|charges|amount|shulk|contribution)\b"
    r"|\b(?:seat|slot)\s+(?:reservation|locking|booking|confirmation)\s+(?:fee|fees|charge|charges|payment|amount|contribution)\b"
    r"|\b(?:candidate\s+)?onboarding\s+(?:contribution|charge|charges)\b"
    r"|\b(?:pay|paying|bhejo|jama)\b.{0,35}\b(?:at|during|for|upon)\s+registration\b"
    r"|\b(?:first|initial)\s+payment\b.{0,35}\b(?:registration|₹|rs\.?|inr|\$|€|£|\d)"
    r"|\bat\s+registration\b"
)
_APPLICATION_FEE_RE = re.compile(
    r"(?i)\b(?:application|processing|portal|certificate|verification|documentation|exam)\s+(?:fee|fees|charges?|amount)\b"
)
_TASK_ACTIVATION_FEE_RE = re.compile(
    r"(?i)\b(?:task|level|vip|order|merchant|mission|quota)\s+(?:activation|unlock|recharge|upgrade|top[- ]?up|deposit|booking)\s*"
    r"(?:fee|fees|charge|charges|amount|payment)?\b"
    r"|\b(?:pay|deposit|recharge|transfer)\b.{0,40}\b(?:to\s+)?(?:unlock|activate|complete)\s+(?:the\s+)?(?:next\s+|vip\s+)?(?:task|tasks|level|orders?|payout)\b"
)
_WITHDRAWAL_FEE_RE = re.compile(
    r"(?i)\b(?:withdrawal|payout|release|clearance|unfreeze|frozen\s+(?:balance|account)|margin)\s+"
    r"(?:processing\s+)?(?:fee|fees|charge|charges|tax|deposit|payment)\b"
    r"|\b(?:pay|deposit|transfer)\b.{0,40}\b(?:to\s+)?(?:withdraw|release|unlock|unfreeze)\s+(?:your\s+)?(?:earnings|balance|funds|salary|payout)\b"
)
_HINGLISH_OUTBOUND_FEE_RE = re.compile(
    r"(?i)\b(?:(?:registration|joining|seat|training|security|verification)\s+(?:shulk|paisa|paise|jama)|"
    r"(?:pehle|advance)\s+(?:paisa|paise|amount|fee|payment)\s+(?:bhejo|bhejna|jama\s+karo|karna\s+hoga))\b"
)
_NEGATED_FEE_RE = re.compile(
    r"(?i)\b(?:no\s+(?:registration|application|hidden|upfront|joining|training|processing|seat)?\s*(?:fee|fees|charges?|deposit)|"
    r"zero\s+(?:registration|application|hidden|upfront)?\s*(?:fee|fees|charges?)|"
    r"never\s+(?:pay|ask\s+for|charge)\s+(?:any\s+)?(?:fee|fees|money|deposit|charges?)|"
    r"free\s+of\s+cost|without\s+any\s+(?:fee|fees|charges?|deposit)|"
    r"(?:company|employer)\s+(?:pays|bears|covers|reimburses))\b"
)
_PAYMENT_METHOD_RE = re.compile(
    r"(?i)\b(upi(?:\s+id)?|gpay|google\s+pay|phonepe|paytm|bhim|neft|imps|rtgs|bank\s+transfer|"
    r"crypto|usdt|bitcoin|wire\s+transfer|qr\s+code|payment\s+link)\b"
)
_BEFORE_INTERVIEW_TIMING_RE = re.compile(
    r"(?i)\b(?:before|prior\s+to)\s+(?:the\s+)?(?:interview|shortlist|offer|onboarding)\b"
)
_BEFORE_OFFER_TIMING_RE = re.compile(
    r"(?i)\b(?:before|to\s+receive)\s+(?:the\s+)?(?:offer\s+letter|joining\s+letter|appointment)\b"
)
_AFTER_JOINING_TIMING_RE = re.compile(
    r"(?i)\b(?:after\s+(?:joining|completion|first\s+month|probation)|deducted\s+from\s+salary)\b"
)
_SECURITY_DEPOSIT_RE = re.compile(r"(?i)\b(?:refundable\s+|non[- ]refundable\s+)?(?:security\s+)?deposit\b")
_INSTALLMENT_RE = re.compile(
    r"(?i)\b(?:remaining|balance|second|2nd|third|3rd|fourth|4th|next|subsequent|final)\b.{0,45}"
    r"\b(?:₹|rs\.?|inr|\$|€|£|\d|payable|due|later|within\s+\d|working\s+days|business\s+days|days\s+of|installment|emi|payment)\b"
    r"|\b(?:within\s+\d+(?:\s*[-–to]+\s*\d+)?\s+(?:working\s+|business\s+)?days\s+of\s+(?:the\s+)?(?:first|initial|registration|booking)\s+payment)\b"
    r"|\b(?:(?:payable|due|paid|balance)\s+later)\b"
)
_INSTALLMENT_GENERIC_RE = re.compile(r"(?i)\b(?:installment|emi|split\s+payment)\b")
_DEADLINE_RE = re.compile(
    r"(?i)\b(?:pay(?:ment)?\s+(?:by|before|deadline)|due\s+(?:by|on|date)|last\s+date\s+to\s+pay)\b"
)

_NON_REFUNDABLE_RE = re.compile(r"(?i)\b(?:non[- ]?refundable|no\s+refund)\b")
_REFUNDABLE_RE = re.compile(r"(?i)\b(?:100%\s+)?refundable\b")
_BENEFICIARY_RE = re.compile(
    r"(?i)\b(?:payable\s+to|paid\s+to|transfer\s+to|beneficiary\s*[:\-])\s*([A-Z0-9][A-Za-z0-9 &.'-]{2,60})"
)

_EXAMPLE_SECTION_HEADING_RE = re.compile(
    r"(?i)^(?:[-*•]\s*)?(?:for\s+example|example(?:\s+\d+)?|illustration(?:\s+\d+)?|sample(?:\s+(?:calculation|breakdown|payout|scenario))?|breakdown\s+example|scenario(?:\s+\d+)?|walkthrough|hypothetical(?:\s+scenario)?|case\s+study|how\s+(?:this|it)\s+works(?:\s*\(example\))?)\s*[:\-–—]?\s*"
)
_EXAMPLE_INLINE_RE = re.compile(
    r"(?i)\b(?:for\s+example|for\s+instance|as\s+an\s+example|in\s+this\s+example|consider\s+an\s+example|as\s+an\s+illustration|e\.g\.?,|sample\s+(?:calculation|breakdown)|"
    r"suppose\s+(?:a|an|your|you|someone|one|\d+)\s+(?:friend|peer|candidate|student|user|referral|person)?|"
    r"assume\s+(?:a|your|one|you)\s+(?:friend|peer|join)?|if\s+(?:your\s+|a\s+)?friend\s+(?:enrol(?:l)?s|joins|registers|pays))\b"
)
_PRIMARY_SECTION_HEADING_RE = re.compile(
    r"(?i)^(?:fee\s+structure|program\s+fees?|payment\s+(?:details|schedule|terms|options?)|important\s+(?:notes?|terms)|"
    r"terms\s+(?:&|and)\s+conditions|how\s+to\s+(?:apply|register|enrol(?:l)?)|refund\s+policy|summary)\s*[:\-–—]?$"
)

_CURRENCY_MAP = {
    "₹": "INR",
    "rs": "INR",
    "rs.": "INR",
    "inr": "INR",
    "$": "USD",
    "usd": "USD",
    "€": "EUR",
    "eur": "EUR",
    "£": "GBP",
    "gbp": "GBP",
}

_LABEL_ONLY_LINE_RE = re.compile(
    r"(?i)^(?:total\s+)?(?:program|course|training|registration|application|enrol(?:l)?ment)\s+(?:fee|fees|payment|amount|cost)\s*[:\-–—]?$"
    r"|^(?:(?:option\s*\d+\s*[:\-–—]?\s*)?(?:full|total|one[- ]time|lump[- ]?sum)\s+(?:fee|fees|payment|option|plan))\s*[:\-–—]?$"
    r"|^(?:referral\s+(?:reward|bonus)|stipend|salary|security\s+deposit|remaining\s+(?:balance|amount|payment))\s*[:\-–—]?$"
)
_MISSING_AMOUNT_SENTENCE_RE = re.compile(r"(?i)\b(?:applies|required|mandatory|applicable|charged|payable)\b")


def _normalize_label_lines(text: str) -> str:
    """Re-join HTML-split financial labels while preserving blank-line paragraph boundaries."""
    raw_lines = [ln.strip() for ln in text.splitlines()]
    merged: list[str] = []
    idx = 0
    while idx < len(raw_lines):
        cur = raw_lines[idx]
        if not cur:
            if merged and merged[-1] != "":
                merged.append("")
            idx += 1
            continue

        tail_segment = re.split(r"[.!?;]\s*", cur)[-1].strip()
        # Look ahead past blank line only if next non-empty is not separated by paragraph break
        if (
            idx + 1 < len(raw_lines)
            and raw_lines[idx + 1]
            and _LABEL_ONLY_LINE_RE.match(tail_segment)
            and not _AMOUNT_RE.search(tail_segment)
            and _AMOUNT_RE.search(raw_lines[idx + 1])
            and len(raw_lines[idx + 1]) <= 90
        ):
            sep = " " if cur.endswith((":", "-", "–", "—")) else ": "
            merged.append(f"{cur}{sep}{raw_lines[idx + 1]}")
            idx += 2
            continue
        merged.append(cur)
        idx += 1
    return "\n".join(merged)


def _format_amount_match(m: re.Match[str]) -> tuple[str, str | None]:
    if m.group("lpa"):
        return f"{m.group('lpa')} LPA", "INR"
    prefix_raw = (m.group("prefix") or "").strip()
    prefix_lower = prefix_raw.lower()
    num = (m.group("num") or "").strip()
    currency = _CURRENCY_MAP.get(prefix_lower)
    display = f"{prefix_raw}{num}" if prefix_raw in {"₹", "$", "€", "£"} else f"{prefix_raw} {num}"
    return display.strip(), currency


def _normalize_amount_key(amount: str | None, currency: str | None) -> str:
    if not amount:
        return "none"
    digits = re.sub(r"[^\d.]", "", amount)
    return f"{currency or 'UNK'}:{digits}" if digits else amount.lower()


def _extract_refundability(clause: str) -> str:
    if _NON_REFUNDABLE_RE.search(clause):
        return "non_refundable"
    if _REFUNDABLE_RE.search(clause):
        return "refundable"
    return "unknown"


def _extract_payment_method(span: str) -> str | None:
    m = _PAYMENT_METHOD_RE.search(span)
    return m.group(1).strip() if m else None


def _extract_payment_timing(span: str, claim_type: FinancialClaimType) -> str:
    if claim_type == "withdrawal_fee":
        return "before_withdrawal"
    if claim_type == "task_activation_fee":
        return "during_task"
    if claim_type == "installment_schedule":
        return "installment_later"
    if _BEFORE_INTERVIEW_TIMING_RE.search(span):
        return "before_interview"
    if _BEFORE_OFFER_TIMING_RE.search(span):
        return "before_offer"
    if _AFTER_JOINING_TIMING_RE.search(span):
        return "after_joining"
    if claim_type == "registration_fee" or re.search(
        r"(?i)\b(?:at\s+registration|seat\s+(?:reservation|locking|booking)|onboarding\s+contribution)\b", span
    ):
        return "at_registration"
    return "unspecified"


def _extract_refund_claim_text(span: str, refundability: str) -> str | None:
    if refundability == "refundable":
        m = re.search(r"(?i)((?:100%\s+)?refundable(?:\s+[a-z0-9 ,\-]{3,60})?)", span)
        return m.group(1).strip(" .,;")[:200] if m else "Claimed refundable"
    if refundability == "non_refundable":
        return "Marked non-refundable"
    return None


def _extract_condition(clause: str, claim_type: FinancialClaimType) -> str | None:
    if claim_type == "referral_reward":
        m = re.search(
            r"(?i)\b((?:per|for\s+(?:every|each))\s+(?:successful\s+)?(?:referral|enrol(?:l)?ment|candidate|friend|signup))\b",
            clause,
        )
        return m.group(1) if m else "upon qualifying referral"
    if claim_type == "registration_fee":
        if re.search(r"(?i)\b(?:at|during|upon)\s+registration\b", clause):
            return "at registration"
        if re.search(r"(?i)\b(?:lock|confirm|secure|reserve)\b", clause):
            return "to confirm or reserve seat"
    if claim_type == "installment_schedule":
        m_within = re.search(
            r"(?i)\b(within\s+\d+(?:\s*[-–to]+\s*\d+)?\s+(?:working\s+|business\s+)?days(?:\s+of\s+(?:the\s+)?(?:first|initial|registration)\s+payment)?)\b",
            clause,
        )
        if m_within:
            return m_within.group(1).strip()
        if re.search(r"(?i)\bpayable\s+later\b", clause):
            return "remaining balance payable later"
        m = re.search(r"(?i)\b((?:payable|due|after)\s+[a-z0-9 ,\-–]{3,45})", clause)
        return m.group(1).strip(" .,;") if m else "installment payment"
    if claim_type == "payment_deadline":
        m = re.search(r"(?i)\b((?:by|before|on)\s+[A-Za-z0-9, /-]{3,35})", clause)
        return m.group(1).strip() if m else None
    return None


def _distinct_qualifier(local_span: str, claim_type: FinancialClaimType) -> str:
    """Distinguish genuinely distinct numbered milestones without duplicating restated installments."""
    if claim_type == "installment_schedule":
        parts: list[str] = []
        ord_m = re.search(
            r"(?i)\b(1st|first|2nd|second|3rd|third|4th|fourth|month\s+\d+|week\s+\d+|phase\s+\d+|part\s+\d+)\b",
            local_span,
        )
        if ord_m:
            raw_ord = ord_m.group(1).lower()
            ord_norm = {
                "first": "1st",
                "second": "2nd",
                "third": "3rd",
                "fourth": "4th",
            }.get(raw_ord, raw_ord)
            # "of the first payment" describes the baseline registration payment, not the 1st installment milestone itself
            if not re.search(r"(?i)\bof\s+(?:the\s+)?first\s+payment\b", local_span):
                parts.append(f"ord:{ord_norm}")
        after_m = re.search(r"(?i)\bafter\s+\d+\s+(?:days?|weeks?|months?)\b", local_span)
        if after_m and parts:
            parts.append(re.sub(r"\s+", "", after_m.group(0).lower()))
        return "|".join(parts)
    if claim_type in {"program_fee", "training_fee", "registration_fee", "application_fee"}:
        tier_m = re.search(r"(?i)\b(basic|standard|pro|premium|advanced|starter)\s+(?:tier|plan|track)\b", local_span)
        if tier_m:
            return f"tier:{tier_m.group(1).lower()}"
    return ""


def _local_amount_context(clause: str, amount_matches: list[re.Match[str]], idx: int) -> str:
    """Slice a tight contextual sub-span owned by amount_matches[idx] without crossing neighbor amounts."""
    m = amount_matches[idx]
    prev_end = amount_matches[idx - 1].end() if idx > 0 else 0
    next_start = amount_matches[idx + 1].start() if idx + 1 < len(amount_matches) else len(clause)

    left_window = clause[prev_end : m.start()]
    right_window = clause[m.end() : next_start]

    left_parts = _SUBCLAUSE_DELIM_RE.split(left_window)
    right_parts = _SUBCLAUSE_DELIM_RE.split(right_window)
    left_local = left_parts[-1] if left_parts else left_window
    right_local = right_parts[0] if right_parts else right_window
    local = f"{left_local}{m.group(0)}{right_local}".strip()
    if len(local) >= 6:
        return local
    return clause[prev_end:next_start].strip()


class FinancialClaimExtractor:
    """Extracts typed, provenance-backed FinancialClaimDTO entries cleanly separated from illustrative examples."""

    def extract_partitioned(self, text: str) -> tuple[list[FinancialClaimDTO], list[FinancialClaimDTO]]:
        """Return (primary_claims, illustrative_claims) preserving exact sentence & scope provenance."""
        if not text.strip():
            return [], []

        has_referral_doc_context = bool(_REFERRAL_DOC_CONTEXT_RE.search(text))
        normalized_text = _normalize_label_lines(text)

        primary_map: dict[tuple[str, str, str], FinancialClaimDTO] = {}
        primary_order: list[tuple[str, str, str]] = []
        example_map: dict[tuple[str, str, str], FinancialClaimDTO] = {}
        example_order: list[tuple[str, str, str]] = []

        in_example_section = False
        saw_blank_line = False

        for line in normalized_text.splitlines():
            stripped_line = line.strip()
            if not stripped_line:
                saw_blank_line = True
                continue

            if _EXAMPLE_SECTION_HEADING_RE.match(stripped_line):
                in_example_section = True
                saw_blank_line = False
            elif _PRIMARY_SECTION_HEADING_RE.match(stripped_line):
                in_example_section = False
                saw_blank_line = False
            elif saw_blank_line and in_example_section:
                # Exit example block on a new non-bullet paragraph unless it starts an illustrative line
                is_bullet_or_example = bool(
                    re.match(r"^(?:[-*•]|\d+[.)]|suppose|assume|if\s+)", stripped_line, re.I)
                    or _EXAMPLE_INLINE_RE.search(stripped_line)
                )
                if not is_bullet_or_example:
                    in_example_section = False
                saw_blank_line = False
            else:
                saw_blank_line = False

            for raw_clause in _CLAUSE_SPLIT_RE.split(stripped_line):
                clause = raw_clause.strip()
                if len(clause) < 6:
                    continue

                is_example_clause = in_example_section or bool(_EXAMPLE_INLINE_RE.search(clause))
                claim_scope = "illustrative_example" if is_example_clause else "primary_message"
                target_map = example_map if is_example_clause else primary_map
                target_order = example_order if is_example_clause else primary_order

                amount_matches = list(_AMOUNT_RE.finditer(clause))
                if amount_matches:
                    for idx, amt_match in enumerate(amount_matches):
                        local_span = _local_amount_context(clause, amount_matches, idx)
                        claim_type, direction, purpose = self._classify_span(
                            local_span,
                            has_referral_doc_context=has_referral_doc_context,
                        )
                        if claim_type is None and len(amount_matches) == 1:
                            if _INBOUND_USER_PAYOUT_RE.search(local_span):
                                if has_referral_doc_context or _REFERRAL_DOC_CONTEXT_RE.search(clause):
                                    claim_type = "referral_reward"
                                    direction = "conditional_reward"
                                    purpose = "Referral reward per successful referral or enrolment"
                            else:
                                claim_type, direction, purpose = self._classify_span(
                                    clause,
                                    has_referral_doc_context=has_referral_doc_context,
                                )
                                local_span = clause
                        if claim_type is None:
                            continue
                        if direction == "outbound_from_user" and (
                            _NEGATED_FEE_RE.search(local_span) or (len(amount_matches) == 1 and _NEGATED_FEE_RE.search(clause))
                        ):
                            continue

                        amount, currency = _format_amount_match(amt_match)
                        refundability = _extract_refundability(local_span)
                        if refundability == "unknown" and len(amount_matches) == 1:
                            refundability = _extract_refundability(clause)
                        if claim_type == "refundable_deposit":
                            refundability = "refundable"
                        elif claim_type == "non_refundable_deposit":
                            refundability = "non_refundable"

                        cond_source = local_span if len(amount_matches) > 1 else clause
                        condition = _extract_condition(cond_source, claim_type)
                        ben_m = _BENEFICIARY_RE.search(local_span)
                        if ben_m is None and len(amount_matches) == 1:
                            ben_m = _BENEFICIARY_RE.search(clause)
                        beneficiary = ben_m.group(1).strip(" .,-") if ben_m else None
                        payment_method = _extract_payment_method(local_span) or (
                            _extract_payment_method(clause) if len(amount_matches) == 1 else None
                        )
                        payment_timing = _extract_payment_timing(cond_source, claim_type)
                        refund_claim = _extract_refund_claim_text(cond_source, refundability)

                        qualifier = _distinct_qualifier(local_span, claim_type)
                        dedup_key = (claim_type, _normalize_amount_key(amount, currency), qualifier)

                        strength = (
                            EvidenceStrength.STRONG
                            if direction in {"outbound_from_user", "conditional_reward", "inbound_to_user"}
                            else EvidenceStrength.MODERATE
                        )
                        prov = (
                            "financial_extractor:illustrative_example"
                            if is_example_clause
                            else "financial_extractor:primary_clause"
                        )
                        candidate = FinancialClaimDTO(
                            claim_type=claim_type,
                            amount=amount,
                            currency=currency,
                            payment_direction=direction,  # type: ignore[arg-type]
                            payment_purpose=purpose,
                            beneficiary=beneficiary,
                            payment_recipient=beneficiary,
                            payment_method=payment_method,
                            payment_timing=payment_timing,  # type: ignore[arg-type]
                            condition=condition,
                            refundability=refundability,  # type: ignore[arg-type]
                            refund_claim=refund_claim,
                            supporting_text=local_span[:280],
                            source_sentence=clause[:380],
                            source_span=local_span[:380],
                            claim_scope=claim_scope,  # type: ignore[arg-type]
                            extraction_method="deterministic_semantic",
                            confidence="high",
                            provenance=prov,
                            source_reference=(
                                "extractor:financial_example"
                                if is_example_clause
                                else "extractor:financial_span"
                            ),
                            evidence_strength=strength,
                        )
                        self._upsert_dedup(target_map, target_order, dedup_key, candidate)
                else:
                    if _LABEL_ONLY_LINE_RE.match(clause) and not _MISSING_AMOUNT_SENTENCE_RE.search(clause):
                        continue
                    if (
                        not _MISSING_AMOUNT_SENTENCE_RE.search(clause)
                        and not _DEADLINE_RE.search(clause)
                        and not _TASK_ACTIVATION_FEE_RE.search(clause)
                        and not _WITHDRAWAL_FEE_RE.search(clause)
                        and not _HINGLISH_OUTBOUND_FEE_RE.search(clause)
                    ):
                        continue
                    claim_type, direction, purpose = self._classify_span(
                        clause,
                        has_referral_doc_context=has_referral_doc_context,
                    )
                    if claim_type is None:
                        continue
                    if direction == "outbound_from_user" and _NEGATED_FEE_RE.search(clause):
                        continue
                    dedup_key = (claim_type, "none", _distinct_qualifier(clause, claim_type))
                    refundability = _extract_refundability(clause)
                    payment_method = _extract_payment_method(clause)
                    payment_timing = _extract_payment_timing(clause, claim_type)
                    prov = (
                        "financial_extractor:illustrative_example_no_amount"
                        if is_example_clause
                        else "financial_extractor:no_amount_clause"
                    )
                    candidate = FinancialClaimDTO(
                        claim_type=claim_type,
                        amount=None,
                        currency=None,
                        payment_direction=direction,  # type: ignore[arg-type]
                        payment_purpose=purpose,
                        beneficiary=None,
                        payment_recipient=None,
                        payment_method=payment_method,
                        payment_timing=payment_timing,  # type: ignore[arg-type]
                        condition=_extract_condition(clause, claim_type),
                        refundability=refundability,  # type: ignore[arg-type]
                        refund_claim=_extract_refund_claim_text(clause, refundability),
                        supporting_text=clause[:280],
                        source_sentence=clause[:380],
                        source_span=clause[:380],
                        claim_scope=claim_scope,  # type: ignore[arg-type]
                        extraction_method="deterministic_semantic",
                        confidence="medium",
                        provenance=prov,
                        source_reference=(
                            "extractor:financial_example_no_amount"
                            if is_example_clause
                            else "extractor:financial_clause_no_amount"
                        ),
                        evidence_strength=EvidenceStrength.MODERATE,
                    )
                    self._upsert_dedup(target_map, target_order, dedup_key, candidate)

        primary_claims = self._finalize_claims(primary_map, primary_order)
        illustrative_claims = self._finalize_claims(example_map, example_order)
        return primary_claims[:30], illustrative_claims[:30]

    def extract(self, text: str) -> list[FinancialClaimDTO]:
        """Return primary canonical FinancialClaimDTO entries (excluding illustrative examples)."""
        primary_claims, _ = self.extract_partitioned(text)
        return primary_claims

    @staticmethod
    def _upsert_dedup(
        store: dict[tuple[str, str, str], FinancialClaimDTO],
        order: list[tuple[str, str, str]],
        key: tuple[str, str, str],
        candidate: FinancialClaimDTO,
    ) -> None:
        existing = store.get(key)
        if existing is None:
            store[key] = candidate
            order.append(key)
            return

        # Keep the richer duplicate (e.g. states beneficiary, refundability, or condition)
        existing_score = (
            int(existing.beneficiary is not None)
            + int(existing.refundability != "unknown")
            + int(existing.condition is not None)
        )
        cand_score = (
            int(candidate.beneficiary is not None)
            + int(candidate.refundability != "unknown")
            + int(candidate.condition is not None)
        )
        if cand_score > existing_score:
            store[key] = candidate

    @staticmethod
    def _finalize_claims(
        store: dict[tuple[str, str, str], FinancialClaimDTO],
        order: list[tuple[str, str, str]],
    ) -> list[FinancialClaimDTO]:
        types_with_amounts = {
            store[k].claim_type
            for k in order
            if store[k].amount is not None
        }
        result: list[FinancialClaimDTO] = []
        for k in order:
            item = store[k]
            # Suppress redundant Unknown-amount duplicate if an explicit-amount claim of that exact type exists
            if item.amount is None and item.claim_type in types_with_amounts:
                continue
            result.append(item)
        return result

    @staticmethod
    def _classify_span(
        span: str,
        *,
        has_referral_doc_context: bool = False,
    ) -> tuple[FinancialClaimType | None, str, str]:
        if _REFERRAL_REWARD_RE.search(span):
            return "referral_reward", "conditional_reward", "Referral reward per successful referral or enrolment"
        if _INBOUND_USER_PAYOUT_RE.search(span) and (
            has_referral_doc_context or _REFERRAL_DOC_CONTEXT_RE.search(span)
        ):
            return "referral_reward", "conditional_reward", "Referral reward per successful referral or enrolment"
        if _COMMISSION_RE.search(span):
            return "commission", "conditional_reward", "Commission-based payout"

        if _INSTALLMENT_RE.search(span):
            return "installment_schedule", "schedule_or_deadline", "Deferred or installment payment schedule"
        if _DEADLINE_RE.search(span) and not _REGISTRATION_FEE_RE.search(span):
            return "payment_deadline", "schedule_or_deadline", "Stated payment deadline"

        if _WITHDRAWAL_FEE_RE.search(span):
            return "withdrawal_fee", "outbound_from_user", "Fee demanded to withdraw or unlock earnings"
        if _TASK_ACTIVATION_FEE_RE.search(span):
            return "task_activation_fee", "outbound_from_user", "Payment demanded to unlock or activate tasks"
        if _PROGRAM_FEE_RE.search(span):
            return "program_fee", "outbound_from_user", "Total training or program fee"
        if _TRAINING_FEE_RE.search(span):
            return "training_fee", "outbound_from_user", "Training, onboarding material, or certification fee"
        if _REGISTRATION_FEE_RE.search(span):
            return "registration_fee", "outbound_from_user", "Registration, onboarding contribution, or seat-reservation charge"
        if _HINGLISH_OUTBOUND_FEE_RE.search(span):
            return "registration_fee", "outbound_from_user", "Advance payment or joining charge in Hindi/Hinglish text"
        if _INSTALLMENT_GENERIC_RE.search(span):
            return "installment_schedule", "schedule_or_deadline", "Deferred or installment payment schedule"
        if _APPLICATION_FEE_RE.search(span):
            return "application_fee", "outbound_from_user", "Application or processing fee"

        if _SECURITY_DEPOSIT_RE.search(span):
            if _NON_REFUNDABLE_RE.search(span):
                return "non_refundable_deposit", "outbound_from_user", "Non-refundable deposit"
            if _REFUNDABLE_RE.search(span):
                return "refundable_deposit", "outbound_from_user", "Refundable deposit"
            return "security_deposit", "outbound_from_user", "Security or seat deposit"

        if _STIPEND_RE.search(span):
            return "internship_stipend", "inbound_to_user", "Internship stipend"
        if _SALARY_RE.search(span):
            return "salary", "inbound_to_user", "Employment salary or compensation"

        return None, "unknown", ""
