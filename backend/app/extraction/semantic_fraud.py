"""Semantic fraud, task-scam, bilingual Hinglish, and context-aware identity-harvesting analyzer."""

from __future__ import annotations

from dataclasses import dataclass
import re
from urllib.parse import urlsplit

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.common import IngestionSource, InputType, Severity
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import (
    ContextualContradictionDTO,
    FinancialClaimDTO,
    IdentityDataRequestDTO,
    ManipulationSignalDTO,
)

_VERIFIED_HR_PORTALS = frozenset(
    {
        "greenhouse.io",
        "boards.greenhouse.io",
        "lever.co",
        "jobs.lever.co",
        "workday.com",
        "myworkdayjobs.com",
        "bamboohr.com",
        "rippling.com",
        "adp.com",
        "icims.com",
        "smartrecruiters.com",
        "successfactors.com",
        "ashbyhq.com",
        "docusign.com",
        "docusign.net",
    }
)

_FREE_WEBMAIL_DOMAINS = frozenset(
    {"gmail.com", "googlemail.com", "yahoo.com", "outlook.com", "hotmail.com", "proton.me", "protonmail.com"}
)

_IDENTITY_ITEM_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("aadhaar", re.compile(r"(?i)\b(?:aadhaar|aadhar|uidai)\b|आधार")),
    ("pan_card", re.compile(r"(?i)\b(?:pan\s+(?:card|number|details|scan|copy)|पैन\s*कार्ड)\b|पैन")),
    ("bank_passbook", re.compile(r"(?i)\b(?:bank\s+passbook|passbook\s+(?:copy|scan|photo|front\s+page)|पासबुक)\b")),
    ("cancelled_cheque", re.compile(r"(?i)\b(?:cancel(?:led)?\s+cheque|blank\s+cheque|canceled\s+check)\b")),
    ("bank_account_details", re.compile(r"(?i)\b(?:bank\s+account\s+(?:number|details)|ifsc\s+code|routing\s+number|account\s+statement)\b")),
    ("kyc_selfie_or_id", re.compile(r"(?i)\b(?:kyc\s+(?:documents?|verification|details)|video\s+kyc|selfie\s+with\s+(?:id|aadhaar|pan|document))\b")),
    ("government_id_or_passport", re.compile(r"(?i)\b(?:passport\s+(?:copy|scan|number)|driving\s+licen[cs]e|voter\s+id|govt\.?\s+id|government\s+id)\b")),
)

_DOCUMENT_REQUEST_VERB_RE = re.compile(
    r"(?i)\b(?:submit|send|upload|share|provide|email|forward|attach|verify|complete\s+verification|bhejo|bhejein|jama\s+karo|upload\s+karo)\b|भेजें|जमा\s+करें|अपलोड\s+करें"
)

_POST_OFFER_ONBOARDING_RE = re.compile(
    r"(?i)\b(?:following\s+(?:your\s+)?(?:signed|accepted)\s+offer|post[- ]offer\s+onboarding|welcome\s+aboard|"
    r"payroll\s+(?:setup|processing|compliance)|tax\s+compliance|background\s+(?:check|verification)\s+(?:vendor|partner)|"
    r"direct\s+deposit\s+(?:setup|payroll)|after\s+accepting\s+(?:the\s+)?offer|joining\s+formalities\s+(?:on|via)\s+(?:workday|greenhouse|bamboohr|adp|rippling|hr\s+portal))\b"
)

_TELEGRAM_HANDLE_RE = re.compile(
    r"(?i)(?:\bt\.me/[A-Za-z0-9_]{4,}\b|@[A-Za-z0-9_]{4,}(?=.{0,60}\btelegram\b)|\btelegram\b.{0,60}@[A-Za-z0-9_]{4,}|\btelegram\s+(?:mentor|manager|receptionist|hr|id|channel)\b)"
)
_TASK_SCAM_ACTION_RE = re.compile(
    r"(?i)\b(?:liking|rate|rating|review(?:ing)?|subscribe|subscribers|follow|screenshot)\s+"
    r"(?:hotel|hotels|restaurants?|videos?|youtube|products?|listings?|app|apps|maps|google\s+maps)\b"
    r"|\b(?:daily|part[- ]time|online)\s+(?:tasks?|review\s+tasks?|rating\s+tasks?|order\s+grabbing|merchant\s+orders?)\b"
    r"|\b(?:trial|prepaid|vip|merchant)\s+(?:task|tasks|order|code)\b"
)
_DAILY_EASY_INCOME_RE = re.compile(
    r"(?i)\b(?:earn|make|income)\s+(?:up\s*to\s*)?(?:₹|rs\.?|inr|\$)?\s*\d[\d,]*\s*[-–to\d,]*\s*(?:per\s+day|daily|/day|every\s+day)\b"
)
_PAY_TO_UNLOCK_RE = re.compile(
    r"(?i)\b(?:pay|deposit|recharge|top[- ]?up|transfer)\b.{0,45}\b(?:to\s+)?(?:unlock|activate|complete|upgrade|continue)\s+(?:the\s+)?(?:next\s+|vip\s+)?(?:task|tasks|level|orders?|package)\b"
    r"|\b(?:task|level|vip|order)\s+(?:activation|unlock|recharge|upgrade)\s*(?:fee|deposit|amount|charge)?\b"
)
_WITHDRAWAL_TRAP_RE = re.compile(
    r"(?i)\b(?:withdraw(?:al)?|payout|funds|earnings|balance)\s+(?:is\s+|are\s+)?(?:frozen|blocked|locked|held|pending)\b"
    r"|\b(?:pay|deposit|clear)\b.{0,45}\b(?:to\s+)?(?:withdraw|release|unlock|unfreeze)\s+(?:your\s+)?(?:earnings|balance|funds|payout)\b"
    r"|\b(?:withdrawal|release|unfreeze|clearance)\s+(?:processing\s+)?(?:fee|charges?|tax|tds|deposit)\b"
)
_GUARANTEED_NO_INTERVIEW_RE = re.compile(
    r"(?i)\b(?:100%\s+(?:guaranteed|confirmed|sure)|guaranteed\s+(?:job|internship|selection|placement)|"
    r"direct\s+(?:joining|selection)\s+without\s+interview|no\s+interview\s+required|"
    r"bina\s+interview|pakki\s+(?:job|naukri)|100%\s+placement\s+guarantee)\b"
)
_URGENCY_RE = re.compile(
    r"(?i)\b(?:within\s+(?:1|2|4|6|12|24)\s+hours|urgent(?:ly)?|today\s+only|last\s+chance|immediately|"
    r"spots?\s+(?:left|closing)|offer\s+expires?\s+today|fail(?:ure)?\s+to\s+pay\s+will\s+(?:cancel|forfeit)|"
    r"turant|abhi\s+pay\s+karo|aaj\s+hi|jaldi\s+karo|seat\s+cancel\s+ho\s+jayegi)\b|तुरंत|आज\s+ही"
)
_HINGLISH_FRAUD_RE = re.compile(
    r"(?i)\b(?:pehle\s+(?:paisa|paise|fee|payment)\s+(?:bhejo|jama\s+karo)|bina\s+interview|pakki\s+(?:job|naukri)|"
    r"(?:registration|joining|seat)\s+(?:shulk|paisa|paise)|whatsapp\s+(?:pe|par)\s+(?:aadhaar|pan|documents?|bhejo)|"
    r"ghar\s+baithe\s+(?:kamao|kamaye)|roj\s+\d[\d,]*\s*(?:rupaye|rs|₹)?\s*kamao)\b|"
    r"तुरंत\s+पैसे\s+भेजें|पंजीकरण\s+शुल्क|रजिस्ट्रेशन\s+शुल्क|बिना\s+इंटरव्यू|घर\s+बैठे\s+कमाएं"
)
_DEVANAGARI_RE = re.compile(r"[\u0900-\u097F]")
_GENERIC_PORTAL_ONLY_RE = re.compile(r"(?i)\b(?:at\s+portal|on\s+the\s+portal|via\s+link\s+below|through\s+form)\b")


@dataclass(frozen=True)
class SemanticFraudResult:
    """Typed output produced by SemanticFraudAnalyzer."""

    identity_data_requests: list[IdentityDataRequestDTO]
    manipulation_signals: list[ManipulationSignalDTO]
    contextual_contradictions: list[ContextualContradictionDTO]
    semantic_limitations: list[str]
    has_task_scam_pattern: bool = False
    has_identity_harvesting_risk: bool = False


def _detect_language(text: str) -> str:
    has_devanagari = bool(_DEVANAGARI_RE.search(text))
    has_hinglish = bool(
        re.search(
            r"(?i)\b(?:pehle|bhejo|jama\s+karo|bina|pakki|naukri|kamao|turant|aaj\s+hi|ghar\s+baithe|shulk|rupaye)\b",
            text,
        )
    )
    if has_devanagari or has_hinglish:
        return "hi_hinglish" if re.search(r"(?i)\b(?:karo|hai|bhejo|shulk)\b", text) or has_devanagari else "mixed"
    return "en"


def _extract_hosts(urls: list[str]) -> list[str]:
    hosts: list[str] = []
    for raw in urls:
        try:
            host = (urlsplit(raw).hostname or "").lower().rstrip(".")
        except ValueError:
            host = ""
        if host and host not in hosts:
            hosts.append(host)
    return hosts


def _matches_verified_hr_portal(hosts: list[str]) -> bool:
    for h in hosts:
        if any(h == p or h.endswith(f".{p}") for p in _VERIFIED_HR_PORTALS):
            return True
    return False


def _sender_domain(sender_email: str | None) -> str | None:
    if not sender_email or "@" not in sender_email:
        return None
    return sender_email.rsplit("@", 1)[-1].strip().lower()


class SemanticFraudAnalyzer:
    """Extracts context-aware identity harvesting, task scams, multilingual coercion, and contradictions."""

    def analyze(
        self,
        *,
        envelope: ContentEnvelope,
        text: str,
        financial_claims: list[FinancialClaimDTO],
        claimed_company: str | None,
        claimed_domain: str | None,
        sender_email: str | None,
        extracted_urls: list[str],
        has_from_reply_mismatch: bool,
        has_header_auth_pass: bool,
        ai_result: AIAnalysisResult | None = None,
    ) -> SemanticFraudResult:
        """Analyze message semantics, stages, proportions, manipulation cues, and contradictions."""
        if not text.strip():
            return SemanticFraudResult([], [], [], ["Insufficient text content for semantic fraud analysis."])

        lang = _detect_language(text)
        hosts = _extract_hosts(extracted_urls)
        s_domain = _sender_domain(sender_email)
        uses_free_webmail = bool(s_domain and s_domain in _FREE_WEBMAIL_DOMAINS)
        verified_hr_portal = _matches_verified_hr_portal(hosts)
        uses_telegram_or_wa = bool(
            _TELEGRAM_HANDLE_RE.search(text)
            or re.search(r"(?i)\b(?:whatsapp|wa\.me/|signal\s+app)\b", text)
        )

        # 1. Context-aware Identity Data Requests
        identity_requests = self._analyze_identity_requests(
            envelope=envelope,
            text=text,
            claimed_company=claimed_company,
            claimed_domain=claimed_domain,
            sender_email=sender_email,
            uses_free_webmail=uses_free_webmail,
            verified_hr_portal=verified_hr_portal,
            uses_telegram_or_wa=uses_telegram_or_wa,
            has_header_auth_pass=has_header_auth_pass,
            financial_claims=financial_claims,
            ai_result=ai_result,
        )

        # 2. Manipulation & Task Scam Signals
        manipulation_signals = self._analyze_manipulation_signals(
            text=text,
            lang=lang,
            financial_claims=financial_claims,
            has_from_reply_mismatch=has_from_reply_mismatch,
            ai_result=ai_result,
        )

        # 3. Contextual Contradictions
        contradictions = self._analyze_contradictions(
            text=text,
            financial_claims=financial_claims,
            identity_requests=identity_requests,
            manipulation_signals=manipulation_signals,
            uses_free_webmail=uses_free_webmail,
            ai_result=ai_result,
        )

        limitations: list[str] = []
        if len(text.split()) < 15:
            limitations.append("Short text length limits conversational context assessment.")
        if lang != "en" and (ai_result is None or not ai_result.used_ai):
            limitations.append(
                "Mixed or non-English phrasing used deterministic bilingual semantic rules while AI extraction was unavailable."
            )

        has_task_scam = any(
            sig.signal_type in {"telegram_task_recruitment", "pay_to_unlock_task", "withdrawal_restriction"}
            for sig in manipulation_signals
        )
        has_identity_harvest = any(req.risk_level == "high" for req in identity_requests)

        return SemanticFraudResult(
            identity_data_requests=identity_requests[:10],
            manipulation_signals=manipulation_signals[:15],
            contextual_contradictions=contradictions[:10],
            semantic_limitations=limitations[:10],
            has_task_scam_pattern=has_task_scam,
            has_identity_harvesting_risk=has_identity_harvest,
        )

    def _analyze_identity_requests(
        self,
        *,
        envelope: ContentEnvelope,
        text: str,
        claimed_company: str | None,
        claimed_domain: str | None,
        sender_email: str | None,
        uses_free_webmail: bool,
        verified_hr_portal: bool,
        uses_telegram_or_wa: bool,
        has_header_auth_pass: bool,
        financial_claims: list[FinancialClaimDTO],
        ai_result: AIAnalysisResult | None,
    ) -> list[IdentityDataRequestDTO]:
        requested_items: list[str] = []
        hit_spans: list[str] = []
        for item_name, pat in _IDENTITY_ITEM_PATTERNS:
            m = pat.search(text)
            if m:
                requested_items.append(item_name)
                start = max(0, m.start() - 50)
                end = min(len(text), m.end() + 90)
                snippet = text[start:end].replace("\n", " ").strip()
                if snippet and snippet not in hit_spans:
                    hit_spans.append(snippet)

        # Include AI-detected identity cues if deterministic didn't already capture them cleanly
        ai_id_cues: list[str] = []
        if ai_result and ai_result.used_ai and ai_result.output:
            ai_id_cues = list(ai_result.output.identity_harvest_cues)

        if not requested_items and not ai_id_cues:
            return []

        has_request_verb = bool(_DOCUMENT_REQUEST_VERB_RE.search(text))
        if not has_request_verb and len(requested_items) < 2 and not ai_id_cues:
            # Informational mention of a single ID name without an actionable request
            return []

        is_post_offer = bool(_POST_OFFER_ONBOARDING_RE.search(text))
        is_urgent = bool(_URGENCY_RE.search(text))
        has_outbound_fee = any(fc.payment_direction == "outbound_from_user" for fc in financial_claims)
        requests_high_risk_bank_doc = any(
            it in {"bank_passbook", "cancelled_cheque", "kyc_selfie_or_id"} for it in requested_items
        )
        requests_multiple_sensitive = len(requested_items) >= 2
        generic_portal_only = bool(_GENERIC_PORTAL_ONLY_RE.search(text)) and not verified_hr_portal

        s_domain = _sender_domain(sender_email)
        corporate_sender_ok = bool(s_domain and not uses_free_webmail and (has_header_auth_pass or claimed_domain == s_domain))
        independently_verifiable = bool(verified_hr_portal or (corporate_sender_ok and is_post_offer and not generic_portal_only))

        risk_cues: list[str] = []
        if requests_high_risk_bank_doc:
            risk_cues.append("requests_bank_passbook_or_cancelled_cheque")
        if requests_multiple_sensitive and not independently_verifiable:
            risk_cues.append("multi_id_unverified_collection")
        if is_urgent and (requests_high_risk_bank_doc or requests_multiple_sensitive):
            risk_cues.append("urgent_submission_deadline")
        if uses_telegram_or_wa:
            risk_cues.append("off_platform_messaging_collection")
        if uses_free_webmail:
            risk_cues.append("free_webmail_requester")
        if generic_portal_only or (not claimed_company and not verified_hr_portal):
            risk_cues.append("missing_official_company_or_hr_portal")
        is_document_upload = envelope.provenance.source == IngestionSource.DOCUMENT_UPLOAD
        if has_outbound_fee:
            risk_cues.append("bundled_with_payment_demand")
        if is_document_upload and not is_post_offer and not verified_hr_portal:
            risk_cues.append("standalone_document_kyc_demand")

        if is_post_offer and independently_verifiable and not uses_telegram_or_wa and not uses_free_webmail and not has_outbound_fee and "cancelled_cheque" not in requested_items:
            process_stage = "post_offer_verified_onboarding"
            proportionate = True
            risk_level = "low"
            purpose = "Post-offer HR / payroll compliance onboarding"
        elif is_post_offer:
            process_stage = "post_offer_unverified"
            proportionate = False
            risk_level = "high" if (requests_high_risk_bank_doc or uses_telegram_or_wa or uses_free_webmail or has_outbound_fee) else "medium"
            purpose = "Unverified post-offer document submission"
        elif re.search(r"(?i)\b(?:apply|application|shortlist|interview)\b", text):
            process_stage = "pre_interview_application"
            proportionate = False
            risk_level = "high" if (requests_high_risk_bank_doc or requests_multiple_sensitive or uses_telegram_or_wa) else "medium"
            purpose = "Pre-interview identity/financial document collection"
        else:
            process_stage = "unsolicited_initial" if (is_urgent or not claimed_company or envelope.input_type == InputType.DOCUMENT) else "unknown"
            proportionate = False
            risk_level = (
                "high"
                if (
                    requested_items
                    and (
                        requests_high_risk_bank_doc
                        or requests_multiple_sensitive
                        or is_urgent
                        or uses_telegram_or_wa
                        or uses_free_webmail
                    )
                )
                else "medium"
            )
            purpose = "Unsolicited sensitive identity/bank document collection"

        source_span = " | ".join(hit_spans[:2])[:380] if hit_spans else text[:240]
        requester = sender_email or claimed_company or ("HR Onboarding Portal" if verified_hr_portal else "Unspecified requester")
        provenance = (
            f"semantic_fraud:identity_{'document' if is_document_upload else envelope.input_type.value}"
            if requested_items
            else f"ai_adapter:{ai_result.provider if ai_result else 'semantic'}"
        )

        return [
            IdentityDataRequestDTO(
                requested_items=requested_items or ["identity_or_bank_documents"],
                request_purpose=purpose,
                requester=requester[:200],
                process_stage=process_stage,  # type: ignore[arg-type]
                proportionate=proportionate,
                independently_verifiable=independently_verifiable,
                risk_cues=risk_cues[:12],
                risk_level=risk_level,  # type: ignore[arg-type]
                source_span=source_span,
                provenance=provenance[:120],
            )
        ]

    def _analyze_manipulation_signals(
        self,
        *,
        text: str,
        lang: str,
        financial_claims: list[FinancialClaimDTO],
        has_from_reply_mismatch: bool,
        ai_result: AIAnalysisResult | None,
    ) -> list[ManipulationSignalDTO]:
        signals: list[ManipulationSignalDTO] = []
        seen_types: set[str] = set()

        def add_signal(
            signal_type: str,
            description: str,
            severity: Severity,
            span: str,
            *,
            language: str = lang,
            method: str = "deterministic_semantic",
            confidence: str = "high",
            provenance: str = "semantic_fraud:rule",
        ) -> None:
            if signal_type in seen_types:
                return
            seen_types.add(signal_type)
            signals.append(
                ManipulationSignalDTO(
                    signal_type=signal_type,  # type: ignore[arg-type]
                    description=description[:300],
                    language=language,  # type: ignore[arg-type]
                    severity=severity,
                    source_span=span.strip()[:380] or text[:200],
                    extraction_method=method,  # type: ignore[arg-type]
                    confidence=confidence,  # type: ignore[arg-type]
                    provenance=provenance[:120],
                )
            )

        tg_m = _TELEGRAM_HANDLE_RE.search(text)
        task_m = _TASK_SCAM_ACTION_RE.search(text)
        income_m = _DAILY_EASY_INCOME_RE.search(text)
        if tg_m and (task_m or income_m or re.search(r"(?i)\b(?:task|trial\s+task|mentor|earn|prepaid)\b", text)):
            span = f"{income_m.group(0) + ' ' if income_m else ''}{task_m.group(0) + ' ' if task_m else ''}{tg_m.group(0)}"
            add_signal(
                "telegram_task_recruitment",
                "Solicits online rating/liking or daily earning tasks through an off-platform Telegram handle/mentor.",
                Severity.HIGH,
                span,
                provenance="semantic_fraud:telegram_task",
            )
        elif task_m and income_m:
            add_signal(
                "telegram_task_recruitment",
                "Promises high daily income for repetitive liking/rating tasks typical of prepaid task scams.",
                Severity.HIGH,
                f"{income_m.group(0)} | {task_m.group(0)}",
                provenance="semantic_fraud:daily_task_hook",
            )

        unlock_m = _PAY_TO_UNLOCK_RE.search(text)
        if unlock_m or any(fc.claim_type == "task_activation_fee" for fc in financial_claims):
            span = unlock_m.group(0) if unlock_m else next(
                (fc.supporting_text for fc in financial_claims if fc.claim_type == "task_activation_fee"),
                text[:180],
            )
            add_signal(
                "pay_to_unlock_task",
                "Requires an upfront recharge, deposit, or activation payment to unlock tasks or higher commission levels.",
                Severity.CRITICAL,
                span,
                provenance="semantic_fraud:pay_to_unlock",
            )

        withdraw_m = _WITHDRAWAL_TRAP_RE.search(text)
        if withdraw_m or any(fc.claim_type == "withdrawal_fee" for fc in financial_claims):
            span = withdraw_m.group(0) if withdraw_m else next(
                (fc.supporting_text for fc in financial_claims if fc.claim_type == "withdrawal_fee"),
                text[:180],
            )
            add_signal(
                "withdrawal_restriction",
                "Holds or freezes claimed earnings until the recipient pays a withdrawal, tax, or unfreeze fee.",
                Severity.CRITICAL,
                span,
                provenance="semantic_fraud:withdrawal_trap",
            )

        outbound_claims = [fc for fc in financial_claims if fc.payment_direction == "outbound_from_user"]
        refundable_claims = [
            fc
            for fc in outbound_claims
            if fc.refundability == "refundable" or fc.claim_type == "refundable_deposit"
        ]
        urg_m = _URGENCY_RE.search(text)
        if refundable_claims and (urg_m or any(fc.payment_method for fc in refundable_claims) or len(outbound_claims) >= 1):
            add_signal(
                "refundable_deposit_manipulation",
                "Frames an upfront fee or contribution as a temporary/refundable deposit under time or payment pressure.",
                Severity.HIGH,
                refundable_claims[0].supporting_text,
                provenance="semantic_fraud:refundable_deposit",
            )

        early_fee_claims = [
            fc
            for fc in outbound_claims
            if fc.payment_timing in {"before_interview", "before_offer", "at_registration"}
            and re.search(r"(?i)\b(?:job|intern|internship|offer|hire|placement|interview|selection|mentor|onboarding)\b", text)
        ]
        if early_fee_claims:
            add_signal(
                "upfront_fee_before_interview",
                f"Demands upfront candidate payment ({early_fee_claims[0].claim_type.replace('_', ' ')}) before selection or onboarding.",
                Severity.HIGH,
                early_fee_claims[0].supporting_text,
                provenance="semantic_fraud:early_fee",
            )

        guar_m = _GUARANTEED_NO_INTERVIEW_RE.search(text)
        if guar_m:
            add_signal(
                "guaranteed_selection_pressure",
                "Claims guaranteed selection or direct joining without standard evaluation.",
                Severity.MEDIUM if not outbound_claims else Severity.HIGH,
                guar_m.group(0),
                provenance="semantic_fraud:guaranteed_selection",
            )

        if urg_m:
            add_signal(
                "urgency_pressure",
                "Applies short deadlines or seat-forfeiture threats to pressure immediate action or payment.",
                Severity.MEDIUM,
                urg_m.group(0),
                provenance="semantic_fraud:urgency",
            )

        if has_from_reply_mismatch:
            add_signal(
                "impersonation_or_mismatch",
                "Outer sender identity conflicts with Reply-To or body-claimed author/brand domain.",
                Severity.MEDIUM,
                text[:180],
                provenance="semantic_fraud:sender_mismatch",
            )

        hinglish_m = _HINGLISH_FRAUD_RE.search(text)
        if hinglish_m:
            add_signal(
                "multilingual_coercion",
                "Hindi/Hinglish text applies upfront-payment, fake-guarantee, or off-platform document pressure.",
                Severity.HIGH,
                hinglish_m.group(0),
                language="hi_hinglish",
                provenance="semantic_fraud:hinglish",
            )

        # Optional AI-extracted task scam cues (strictly additive evidence, never assigns final RiskStatus)
        if ai_result and ai_result.used_ai and ai_result.output:
            out = ai_result.output
            for cue in out.task_scam_cues[:4]:
                if "telegram" in cue.lower():
                    add_signal(
                        "telegram_task_recruitment",
                        cue,
                        Severity.MEDIUM,
                        cue,
                        method="ai_structured",
                        confidence="medium",
                        provenance=f"ai_adapter:{ai_result.provider}",
                    )
                elif any(k in cue.lower() for k in ("withdraw", "freeze", "release", "tax")):
                    add_signal(
                        "withdrawal_restriction",
                        cue,
                        Severity.MEDIUM,
                        cue,
                        method="ai_structured",
                        confidence="medium",
                        provenance=f"ai_adapter:{ai_result.provider}",
                    )
                elif any(k in cue.lower() for k in ("unlock", "activate", "recharge", "top-up")):
                    add_signal(
                        "pay_to_unlock_task",
                        cue,
                        Severity.MEDIUM,
                        cue,
                        method="ai_structured",
                        confidence="medium",
                        provenance=f"ai_adapter:{ai_result.provider}",
                    )

        return signals

    def _analyze_contradictions(
        self,
        *,
        text: str,
        financial_claims: list[FinancialClaimDTO],
        identity_requests: list[IdentityDataRequestDTO],
        manipulation_signals: list[ManipulationSignalDTO],
        uses_free_webmail: bool,
        ai_result: AIAnalysisResult | None,
    ) -> list[ContextualContradictionDTO]:
        contradictions: list[ContextualContradictionDTO] = []
        sig_types = {s.signal_type for s in manipulation_signals}
        outbound = [fc for fc in financial_claims if fc.payment_direction == "outbound_from_user"]

        if outbound and re.search(r"(?i)\b(?:no\s+interview|direct\s+joining|already\s+shortlisted|selected\s+for)\b", text):
            contradictions.append(
                ContextualContradictionDTO(
                    contradiction_type="paid_without_screening",
                    description="Message claims candidate selection or direct joining without interview while requiring an outbound payment.",
                    supporting_spans=[outbound[0].supporting_text[:180]],
                    severity=Severity.HIGH,
                )
            )

        if "refundable_deposit_manipulation" in sig_types and ("urgency_pressure" in sig_types or uses_free_webmail):
            ref_claim = next((fc for fc in outbound if fc.refundability == "refundable"), outbound[0])
            contradictions.append(
                ContextualContradictionDTO(
                    contradiction_type="refundable_fee_coercion",
                    description="Claims deposit/contribution is refundable while imposing tight urgency or unverified personal payment/sender channels.",
                    supporting_spans=[ref_claim.supporting_text[:180]],
                    severity=Severity.HIGH,
                )
            )

        if ("pay_to_unlock_task" in sig_types or "withdrawal_restriction" in sig_types) and any(
            fc.payment_direction in {"inbound_to_user", "conditional_reward"} for fc in financial_claims
        ):
            contradictions.append(
                ContextualContradictionDTO(
                    contradiction_type="earnings_behind_payment_wall",
                    description="Promises daily income or rewards while blocking payouts or tasks behind user top-ups or withdrawal fees.",
                    supporting_spans=[text[:200]],
                    severity=Severity.CRITICAL,
                )
            )

        for req in identity_requests:
            if req.risk_level == "high" and "official" in text.lower() and not req.independently_verifiable:
                contradictions.append(
                    ContextualContradictionDTO(
                        contradiction_type="unverified_official_kyc_claim",
                        description="Claims official HR verification while demanding bank passbook or sensitive multi-ID documents without a verifiable corporate portal.",
                        supporting_spans=[req.source_span[:180]],
                        severity=Severity.HIGH,
                    )
                )

        if ai_result and ai_result.used_ai and ai_result.output:
            for note in ai_result.output.contradiction_notes[:3]:
                if len(note.strip()) >= 8 and not any(c.description == note for c in contradictions):
                    contradictions.append(
                        ContextualContradictionDTO(
                            contradiction_type="ai_detected_inconsistency",
                            description=note[:300],
                            supporting_spans=[text[:160]],
                            severity=Severity.MEDIUM,
                        )
                    )

        return contradictions
