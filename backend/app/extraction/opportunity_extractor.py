"""Modular OpportunityExtractionService extracting structured claims with provenance."""

from __future__ import annotations

import email.utils
import logging
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from app.adapters.ai.base import AIAnalysisResult
from app.extraction.financial_extractor import FinancialClaimExtractor
from app.extraction.semantic_fraud import SemanticFraudAnalyzer
from app.schemas.common import ContextCategory, IngestionSource, InputType
from app.schemas.ingestion import ContentEnvelope
from app.schemas.responses import (
    ClaimEvidenceDTO,
    ClaimsDTO,
    ContextClassificationDTO,
    IdentityClaimDTO,
)
from app.services.url_normalization import extract_registrable_domain, refang_url

_FREE_WEBMAIL_DOMAINS = frozenset(
    {
        "gmail.com",
        "yahoo.com",
        "yahoo.co.in",
        "outlook.com",
        "hotmail.com",
        "live.com",
        "proton.me",
        "protonmail.com",
        "icloud.com",
        "rediffmail.com",
        "aol.com",
        "zohomail.in",
        "gmx.com",
    }
)

_NON_COMPANY_TITLE_OR_PROVIDER_NAMES = frozenset(
    {
        "gmail",
        "google mail",
        "outlook",
        "outlook web",
        "yahoo",
        "yahoo mail",
        "proton",
        "proton mail",
        "protonmail",
        "icloud",
        "icloud mail",
        "zoho mail",
        "linkedin",
        "internshala",
        "naukri",
        "naukri.com",
        "indeed",
        "glassdoor",
        "unstop",
        "wellfound",
        "angellist",
        "foundit",
        "shine",
        "monster",
        "greenhouse",
        "lever",
        "workday",
        "ashby",
        "smartrecruiters",
        "google forms",
        "reddit",
        "whatsapp",
        "whatsapp web",
        "telegram",
        "inbox",
        "mail",
        "dashboard",
        "login",
        "sign in",
    }
)
_TITLE_MARKETING_TERMS = frozenset(
    {"journey", "starts", "welcome", "your", "summer", "virtual", "training", "opportunity", "exciting"}
)
_TITLE_COMPANY_SUFFIXES = frozenset(
    {
        "corp",
        "corporation",
        "inc",
        "incorporated",
        "ltd",
        "limited",
        "llc",
        "plc",
        "company",
        "technologies",
        "technology",
        "systems",
        "solutions",
        "labs",
        "lab",
        "group",
    }
)

_WEBMAIL_PAGE_HOSTS = frozenset(
    {
        "mail.google.com",
        "outlook.live.com",
        "outlook.office.com",
        "outlook.office365.com",
        "mail.yahoo.com",
        "mail.proton.me",
        "proton.me",
    }
)

_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,}))\b")
_URL_RE = re.compile(r"(?:https?|hxxps?)://[^\s<>\"'`)\]]+", re.I)

_COMPANY_PATTERNS = (
    re.compile(r"(?im)^\s*(?:company|organization|employer)\s*[:\-]\s*([A-Z0-9][A-Za-z0-9 &.,'-]{1,80})$"),
    re.compile(r"(?i)\b(?:internship|job|role|position|opening|placed|selected|selection|offer)[ \t]+(?:at|with)[ \t]+([A-Z][A-Za-z0-9&.'-]*(?:[ \t]+[A-Z][A-Za-z0-9&.'-]*){0,3})\b"),
    re.compile(r"\b([A-Z][A-Za-z0-9&.'-]*(?:[ \t]+[A-Z][A-Za-z0-9&.'-]*){0,2})[ \t]+(?:is[ \t]+hiring|is[ \t]+looking[ \t]+for|careers)\b"),
)
_EMAIL_COMPANY_LINK_PATTERN = re.compile(
    r"\b([A-Z][A-Za-z0-9&.'-]*(?:[ \t]+[A-Z][A-Za-z0-9&.'-]*){0,3})"
    r"[ \t]+\((?:https?://)[^)]*\)[ \t]+"
    r"(?:invites?|is[ \t]+hiring|is[ \t]+looking[ \t]+for|is[ \t]+recruiting)\b"
)

_ROLE_PATTERNS = (
    re.compile(r"(?im)^\s*(?:role|position|job\s+title|internship\s+title)\s*[:\-]\s*([^\n\r]{3,100})$"),
    re.compile(r"\b([A-Z][A-Za-z0-9/+\- ]{2,40}\b(?:Internship|Intern|Trainee|Engineer|Developer|Analyst|Designer|Manager|Associate))\b"),
)
_GREETING_OR_PROMO_ROLE_RE = re.compile(r"(?i)\b(?:refer\s+a\s+friend|hi\b|hello\b|dear\b|referral\s+program)\b|[\r\n@]")
_TITLE_WEBMAIL_OWNER_RE = re.compile(
    r"\s[-|—]\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*[-|—]\s*(?:Gmail|Outlook|Yahoo|Proton)\b",
    re.I,
)
_EXPLICIT_FROM_TEXT_RE = re.compile(
    r"(?im)^\s*from\s*:\s*([^\r\n]+)$"
)
_RECIPIENT_LINE_EMAIL_RE = re.compile(
    r"(?im)^\s*(?:to|cc|bcc|delivered-to)\s*:\s*([^\r\n]+)$"
)
_NAMED_EMAIL_ATTRIBUTION_RE = re.compile(
    r"([A-Za-z][A-Za-z .'-]{1,50}?)\s*<\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*>"
)
_FORWARDED_MARKER_RE = re.compile(
    r"(?i)(?:forwarded\s+message|original\s+message|begin\s+forwarded\s+message)"
)

_DEPT_RE = re.compile(r"(?im)^\s*department\s*[:\-]\s*([^\n\r]{2,64})$")
_LOC_RE = re.compile(r"(?im)^\s*location\s*[:\-]\s*([^\n\r]{2,80})$")
_EXP_RE = re.compile(r"(?i)\b(\d+\+?\s*(?:years?|yrs?|months?)\s+(?:of\s+)?experience|fresher[s]?\s+(?:welcome|eligible)|0[-–]\d+\s+years?)\b")
_DEADLINE_RE = re.compile(r"(?i)\b(?:apply\s+(?:by|before)|deadline|last\s+date(?:\s+to\s+apply)?)\s*[:\-]?\s*([A-Za-z0-9, /.-]{4,40})")

_logger = logging.getLogger("inksentry.extraction")

_COMPENSATION_RE = re.compile(
    r"(?i)(?:(?<![A-Za-z0-9_])(?:Rs\.?|INR|USD|EUR)|[₹$€£])\s*[\d,]+(?:\s*[-–to]+\s*(?:(?<![A-Za-z0-9_])(?:Rs\.?|INR|USD|EUR)|[₹$€£])?\s*[\d,]+)?(?:\s*(?:/|\s*per\s+)\s*(?:month|mo|annum|year|yr|week|hr|hour|day))?|\b\d+(?:\.\d+)?(?:\s*[-–]\s*\d+(?:\.\d+)?)?\s*LPA\b"
)

_RATE_UNIT_RE = re.compile(r"(?i)\b(?:lpa|k|lac|lakh|crore|hr|hour|day|week|month|mo|annum|year|yr)\b|/(?:hr|hour|day|wk|week|mo|month|yr|year)")
_CONTROL_OR_SYNTAX_RE = re.compile(r"[\r\n\t<>={}\[\]]")


def sanitize_compensation_display(raw: str | None) -> str | None:
    """Validate and clean extracted compensation text; reject malformed parser fragments like 'rs 44'."""
    if not raw:
        return None
    cleaned = " ".join(raw.split()).strip(" .,-:|")
    if not cleaned or len(cleaned) > 64 or _CONTROL_OR_SYNTAX_RE.search(cleaned):
        _logger.debug("discarded_malformed_compensation length=%d", len(raw))
        return None
    if re.search(r"^[a-z]+:[a-z0-9_]+", cleaned, re.I):
        _logger.debug("discarded_prefixed_compensation_token")
        return None

    m_num = re.search(r"[\d,]+(?:\.\d+)?", cleaned)
    if not m_num:
        return None
    try:
        numeric_val = float(m_num.group(0).replace(",", ""))
    except ValueError:
        return None

    has_currency = bool(
        re.search(r"(?i)(?:(?<![A-Za-z0-9_])(?:Rs\.?|INR|USD|EUR|LPA)|[₹$€£])", cleaned)
    )
    if not has_currency:
        return None
    # Reject implausible tiny standalone currency hits (e.g. 'rs 44' without rate unit)
    if numeric_val < 100 and not _RATE_UNIT_RE.search(cleaned):
        _logger.debug("discarded_implausible_small_compensation value=%.1f", numeric_val)
        return None
    return cleaned


def _title_suffix_matches_sender_domain(candidate: str, sender_domain: str | None) -> bool:
    words = candidate.lower().split()
    if not 1 <= len(words) <= 3 or any(
        word.strip(".,:;!?") in _TITLE_MARKETING_TERMS for word in words
    ):
        return False
    if not sender_domain:
        return True
    domain_label = extract_registrable_domain(sender_domain).split(".", 1)[0]
    candidate_words = re.findall(r"[a-z0-9]+", candidate.lower())
    domain_compact = re.sub(r"[^a-z0-9]", "", domain_label)
    candidate_compact = "".join(candidate_words)
    if candidate_compact == domain_compact:
        return True
    while candidate_words and candidate_words[-1] in _TITLE_COMPANY_SUFFIXES:
        candidate_words.pop()
    return bool(candidate_words) and "".join(candidate_words) == domain_compact


def sanitize_entity_text(raw: str | None, *, max_len: int = 80) -> str | None:
    """Validate extracted company/role names to prevent raw parser tokens or garbage in reports."""
    if not raw:
        return None
    cleaned = " ".join(raw.split()).strip(" .,-:|")
    if not cleaned or len(cleaned) < 2 or len(cleaned) > max_len:
        return None
    if _CONTROL_OR_SYNTAX_RE.search(cleaned):
        return None
    if re.fullmatch(r"[\d\W_]+", cleaned):
        return None
    if re.match(r"^(?:comp|org|role|domain|spf_dkim|sender_auth|payee|unavailable|unknown)\s*:", cleaned, re.I):
        return None
    if cleaned.lower() in {"unavailable", "unknown", "none", "null", "n/a", "na"}:
        return None
    return cleaned

_RECRUITER_NAME_PATTERNS = (
    re.compile(r"(?im)^\s*(?:recruiter|hr\s+contact|contact\s+person)\s*[:\-]\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){0,2})$"),
    re.compile(r"(?im)(?:regards|thanks|sincerely)[,\s]*\n+\s*([A-Z][a-z]+(?:\s+[A-Z][a-z]+){1,2})\b"),
)

_FINANCIAL_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("registration_fee", re.compile(r"(?i)\b(?:(?:registration|application|enrollment|processing|portal|certificate|verification)\s+(?:fee|charges?|amount|shulk)|(?:seat|slot)\s+(?:reservation|locking|booking)\s+(?:fee|charges?|amount)|onboarding\s+contribution(?:\s+charge)?)\b.{0,40}")),
    ("security_deposit", re.compile(r"(?i)\b(?:refundable\s+)?(?:security\s+deposit|task\s+(?:activation|unlock|recharge)\s+(?:fee|deposit)|withdrawal\s+(?:processing\s+)?(?:fee|charge|tax))\b.{0,40}")),
    ("training_or_kit_fee", re.compile(r"(?i)\b(?:training|onboarding|laptop|kit|uniform|id\s+card)\s+(?:fee|deposit|charge|purchase|cost)\b.{0,40}")),
    ("pay_to_secure", re.compile(r"(?i)\b(?:pay|transfer|send|deposit|recharge)\b.{0,45}\b(?:(?:lock|confirm|secure|reserve)\s+(?:your\s+)?(?:seat|slot|offer|internship|job)|(?:unlock|activate|withdraw)\s+(?:the\s+|your\s+)?(?:task|tasks|earnings|balance))\b")),
    ("payment_channel_request", re.compile(r"(?i)(?<!paid via )(?<!paid through )(?<!payment method )(?<!method: )\b(?:transfer|send|pay|deposit)\b.{0,30}\b(?:upi|gpay|google\s+pay|phonepe|paytm|bank\s+transfer|wire\s+transfer|personal\s+account|qr\s+code)\b")),
)

_SENSITIVE_REQUEST_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("otp_request", re.compile(r"(?i)\b(?:share|send|enter|provide|reply\s+with|verify)\b.{0,35}\b(?:otp|one[- ]time[- ]password|verification\s+code)\b")),
    ("password_request", re.compile(r"(?i)\b(?:share|send|enter|provide|reply\s+with)\b.{0,35}\b(?:password|passcode|login\s+credentials|pin)\b")),
    ("banking_credentials", re.compile(r"(?i)\b(?:cvv|card\s+number|netbanking|atm\s+pin|bank\s+login|upi\s+pin|bank\s+(?:account|details)\b.{0,25}\b(?:ifsc|routing))\b")),
    ("identity_document_request", re.compile(r"(?i)\b(?:aadhaar|pan\s+card|ssn|social\s+security|passport\s+copy|gov(?:ernment)?\s+id)\b")),
)

_MANIPULATION_PHRASE_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("guaranteed_selection", re.compile(r"(?i)\b(?:100%\s+)?(?:guaranteed\s+(?:selection|placement|job|internship)|direct\s+(?:selection|joining)|no\s+interview\s+required)\b")),
    ("urgency_pressure", re.compile(r"(?i)\b(?:within\s+\d+\s+hours?|urgent(?:ly)?|today\s+only|last\s+chance|limited\s+seats?|immediately\s+confirm|expire[sd]?\s+soon)\b")),
    ("performance_only_comp", re.compile(r"(?i)\b(?:performance[- ]based\s+(?:stipend|salary|pay)|commission[- ]only|unpaid\s+unless)\b")),
)

_SKILLS_KNOWN = (
    "python", "java", "javascript", "typescript", "react", "node.js", "fastapi", "django",
    "sql", "aws", "docker", "kubernetes", "machine learning", "data analysis", "excel", "figma",
)

_APP_URL_HINT_RE = re.compile(r"(?i)(apply|career|job|intern|form|register|recruit|join|hiring|offer|bit\.ly|tinyurl|forms\.gle|typeform|greenhouse|lever|workday|ashby|smartrecruiters|naukri|internshala)")


@dataclass(frozen=True, slots=True)
class OpportunityExtractionResult:
    """Structured claims plus raw extraction flags for SignalEngine and Verifiers."""

    claims: ClaimsDTO
    raw_text: str
    official_website_candidate: str | None = None
    careers_page_candidate: str | None = None
    free_webmail_recruiter: bool = False
    has_guaranteed_selection: bool = False
    has_urgency_pressure: bool = False
    has_performance_only_comp: bool = False
    has_no_interview_claim: bool = False
    from_reply_to_mismatch: bool = False
    ai_contradictions: list[str] = field(default_factory=list)


class OpportunityExtractionService:
    """Extracts structured company, role, compensation, recruiter, and risk claims without inventing values."""

    def extract(
        self,
        envelope: ContentEnvelope,
        *,
        ai_result: AIAnalysisResult | None = None,
        classification: ContextClassificationDTO | None = None,
    ) -> OpportunityExtractionResult:
        """Run deterministic extraction and optionally merge validated AI claims for missing fields."""
        title = (envelope.title or "").strip()
        text = (envelope.text_content or "").strip()
        headers = (envelope.raw_headers or "").strip()
        combined = "\n".join(part for part in (title, text) if part)
        evidences: list[ClaimEvidenceDTO] = []

        is_recruitment_context = (
            classification.is_recruitment_related
            if classification is not None
            else envelope.input_type
            in {
                InputType.OPPORTUNITY,
                InputType.JOB_OPPORTUNITY,
                InputType.INTERNSHIP_OPPORTUNITY,
                InputType.RECRUITMENT_MESSAGE,
            }
        )
        page_host = ""
        if envelope.provenance.page_url:
            try:
                page_host = (urlsplit(envelope.provenance.page_url).hostname or "").lower()
            except ValueError:
                page_host = ""
        is_webmail_page = page_host in _WEBMAIL_PAGE_HOSTS

        def add_ev(
            field_name: str,
            value: str,
            evidence_text: str,
            method: str = "deterministic_regex",
            confidence: str = "medium",
            source_context: str = "body_text",
        ) -> None:
            if len(evidences) >= 50 or not value.strip():
                return
            evidences.append(
                ClaimEvidenceDTO(
                    field_name=field_name,
                    value=value[:500],
                    evidence_text=evidence_text.strip()[:500],
                    extraction_method=method,  # type: ignore[arg-type]
                    confidence=confidence,  # type: ignore[arg-type]
                    source_context=source_context,
                )
            )

        # 1. Sender, Account Owner, Recipient & Reply-To identity parsing with provenance
        identity_records: list[IdentityClaimDTO] = []
        account_owner_emails: set[str] = set()
        recipient_emails: set[str] = set()

        title_owner_m = _TITLE_WEBMAIL_OWNER_RE.search(title)
        if title_owner_m:
            owner_addr = title_owner_m.group(1).strip().lower()
            account_owner_emails.add(owner_addr)
            identity_records.append(
                IdentityClaimDTO(
                    role="account_owner",
                    identifier=None,
                    display_name="Gmail Account Owner (redacted)",
                    provenance="webmail_title_session",
                    confidence="high",
                    is_redacted=True,
                )
            )
        elif envelope.metadata.get("account_owner_redacted") == "true":
            identity_records.append(
                IdentityClaimDTO(
                    role="account_owner",
                    identifier=None,
                    display_name="Webmail Account Owner (redacted)",
                    provenance="browser_dom_account_pill",
                    confidence="high",
                    is_redacted=True,
                )
            )

        for rec_source in (headers, combined):
            for rec_m in _RECIPIENT_LINE_EMAIL_RE.findall(rec_source):
                _, parsed_rec = email.utils.parseaddr(rec_m)
                if parsed_rec and "@" in parsed_rec:
                    recipient_emails.add(parsed_rec.strip().lower())
                for inline_e, _ in _EMAIL_RE.findall(rec_m):
                    recipient_emails.add(inline_e.lower())

        for rec_addr in sorted(recipient_emails)[:5]:
            if rec_addr not in account_owner_emails:
                identity_records.append(
                    IdentityClaimDTO(
                        role="recipient",
                        identifier=None,
                        display_name="Email Recipient (redacted)",
                        provenance="recipient_header_or_line",
                        confidence="high",
                        is_redacted=True,
                    )
                )

        sender_email = self._normalize_email(envelope.sender_email)
        sender_name = (envelope.metadata.get("sender_name") or "").strip() or None
        sender_provenance = (
            envelope.metadata.get("identity_source")
            or ("envelope_sender_email" if sender_email else "")
        )
        reply_to_email = self._normalize_email(envelope.reply_to_email)

        if headers:
            if not sender_email:
                sender_email = self._extract_header_email(headers, "From")
                if sender_email:
                    sender_provenance = "email_from_header"
            if not reply_to_email:
                reply_to_email = self._extract_header_email(headers, "Reply-To")

        if not sender_email:
            for from_line in _EXPLICIT_FROM_TEXT_RE.findall(text):
                parsed_name, parsed_addr = email.utils.parseaddr(from_line)
                if not parsed_addr:
                    m_e = _EMAIL_RE.search(from_line)
                    parsed_addr = m_e.group(1) if m_e else ""
                candidate_from = parsed_addr.strip().lower()
                if candidate_from and candidate_from not in account_owner_emails and candidate_from not in recipient_emails:
                    sender_email = candidate_from
                    sender_provenance = "body_from_header_line"
                    if not sender_name and parsed_name:
                        sender_name = parsed_name.strip()
                    break

        if sender_email and sender_email in account_owner_emails:
            sender_email = None
            sender_provenance = ""

        # Body-text email fallback applies ONLY for non-webmail recruitment submissions lacking structured sender
        candidate_body_emails = [
            e.lower()
            for e, _ in _EMAIL_RE.findall(text)
            if e.lower() not in account_owner_emails and e.lower() not in recipient_emails
        ]
        body_contact_email = (
            candidate_body_emails[0]
            if (is_recruitment_context and not is_webmail_page and candidate_body_emails)
            else None
        )

        recruiter_email = (
            sender_email
            if (sender_email and is_recruitment_context)
            else body_contact_email
        )
        recorded_sender_email = sender_email or body_contact_email

        if sender_email:
            add_ev(
                "sender_email",
                sender_email,
                sender_email,
                "dom_metadata" if sender_provenance == "gmail_dom_sender" else "structured_header",
                "high",
                sender_provenance or "email_header",
            )
            identity_records.append(
                IdentityClaimDTO(
                    role="outer_sender" if sender_provenance == "gmail_dom_sender" else "sender",
                    identifier=sender_email,
                    display_name=sender_name,
                    provenance=sender_provenance or "email_header",
                    confidence="high",
                    is_redacted=False,
                )
            )
        elif recorded_sender_email:
            add_ev("sender_email", recorded_sender_email, recorded_sender_email, "deterministic_regex", "medium", "body_text")
            identity_records.append(
                IdentityClaimDTO(
                    role="recruiter" if is_recruitment_context else "sender",
                    identifier=recorded_sender_email,
                    display_name=None,
                    provenance="recruitment_body_contact",
                    confidence="medium",
                    is_redacted=False,
                )
            )

        # Extract forwarded or body-mentioned authors separately from outer_sender
        seen_body_authors: set[str] = set()
        body_author_candidates: list[tuple[str, str | None, int]] = []
        for m in _NAMED_EMAIL_ATTRIBUTION_RE.finditer(text):
            raw_name = " ".join(m.group(1).strip(" :-|").split())
            addr = m.group(2).strip().lower()
            if (
                addr
                and addr not in account_owner_emails
                and addr not in recipient_emails
                and addr != sender_email
                and addr not in seen_body_authors
            ):
                seen_body_authors.add(addr)
                clean_name = raw_name if (raw_name and len(raw_name) >= 2 and "@" not in raw_name) else None
                body_author_candidates.append((addr, clean_name, m.start()))

        for m in _EMAIL_RE.finditer(text):
            addr = m.group(1).strip().lower()
            if (
                addr
                and addr not in account_owner_emails
                and addr not in recipient_emails
                and addr != sender_email
                and addr not in seen_body_authors
            ):
                seen_body_authors.add(addr)
                body_author_candidates.append((addr, None, m.start()))

        corporate_body_author_email: str | None = None
        for addr, author_name, pos in body_author_candidates[:5]:
            prefix_window = text[max(0, pos - 220) : pos]
            is_forwarded = bool(
                _FORWARDED_MARKER_RE.search(prefix_window)
                or re.search(r"(?im)^\s*from\s*:\s*[^\r\n]*$", prefix_window)
            )
            identity_records.append(
                IdentityClaimDTO(
                    role="forwarded_author" if is_forwarded else "body_mentioned_author",
                    identifier=addr,
                    display_name=author_name,
                    provenance="forwarded_header_block" if is_forwarded else "message_body_attribution",
                    confidence="high" if is_forwarded else "medium",
                    is_redacted=False,
                )
            )
            if corporate_body_author_email is None and "@" in addr:
                dom = addr.split("@", 1)[1].lower()
                if dom not in _FREE_WEBMAIL_DOMAINS:
                    corporate_body_author_email = addr

        if recruiter_email and sender_email and is_recruitment_context:
            identity_records.append(
                IdentityClaimDTO(
                    role="recruiter",
                    identifier=recruiter_email,
                    display_name=sender_name,
                    provenance=sender_provenance or "recruitment_sender",
                    confidence="medium",
                    is_redacted=False,
                )
            )

        if reply_to_email:
            add_ev("reply_to_email", reply_to_email, reply_to_email, "structured_header", "high", "email_header")

        from_reply_mismatch = False
        if sender_email and reply_to_email:
            s_dom = sender_email.split("@", 1)[1].lower()
            r_dom = reply_to_email.split("@", 1)[1].lower()
            if s_dom != r_dom:
                from_reply_mismatch = True

        # 2. Claimed company/organization & domain (skip webmail providers / prose guesses in non-recruitment)
        claimed_company: str | None = None
        claimed_organization: str | None = None
        sender_domain = sender_email.split("@", 1)[1].lower() if (sender_email and "@" in sender_email) else None
        corporate_sender_domain = (
            sender_domain
            if sender_domain and extract_registrable_domain(sender_domain) not in _FREE_WEBMAIL_DOMAINS
            else None
        )
        company_pats = _COMPANY_PATTERNS if is_recruitment_context else (_COMPANY_PATTERNS[0],)
        for pat in company_pats:
            m = pat.search(combined)
            if m:
                candidate = m.group(1).strip(" .,-:|")
                if (
                    2 <= len(candidate) <= 80
                    and candidate.lower() not in {"the", "our", "this", "dear"}
                    and candidate.lower() not in _NON_COMPANY_TITLE_OR_PROVIDER_NAMES
                ):
                    claimed_company = candidate
                    claimed_organization = candidate
                    add_ev("claimed_company", claimed_company, m.group(0), "deterministic_regex", "medium", "body_text")
                    break

        if (
            not claimed_company
            and envelope.input_type == InputType.EMAIL
            and is_recruitment_context
        ):
            link_company_match = _EMAIL_COMPANY_LINK_PATTERN.search(text)
            if link_company_match:
                candidate = link_company_match.group(1).strip(" .,-:|")
                if (
                    2 <= len(candidate) <= 80
                    and candidate.lower() not in _NON_COMPANY_TITLE_OR_PROVIDER_NAMES
                ):
                    claimed_company = candidate
                    claimed_organization = candidate
                    add_ev(
                        "claimed_company",
                        claimed_company,
                        link_company_match.group(0),
                        "deterministic_regex",
                        "medium",
                        "body_text",
                    )

        if (
            not claimed_company
            and is_recruitment_context
            and not is_webmail_page
            and title
            and (" - " in title or " | " in title or " — " in title)
        ):
            parts = [p.strip() for p in re.split(r"\s[-|—]\s", title) if p.strip()]
            if len(parts) >= 2:
                last = parts[-1].replace("Careers", "").replace("Jobs", "").strip()
                if (
                    2 <= len(last) <= 60
                    and "@" not in last
                    and last.lower() not in _NON_COMPANY_TITLE_OR_PROVIDER_NAMES
                    and _title_suffix_matches_sender_domain(last, corporate_sender_domain)
                ):
                    claimed_company = last
                    claimed_organization = last
                    add_ev("claimed_company", claimed_company, title, "dom_metadata", "low", "page_title")

        is_program_context = classification is not None and classification.category in {
            ContextCategory.REFERRAL_PROGRAM,
            ContextCategory.PAID_TRAINING_PROGRAM,
            ContextCategory.EDUCATIONAL_PROMOTION,
        }
        program_domain_email = (
            corporate_body_author_email
            if (is_program_context and corporate_body_author_email and (not sender_domain or sender_domain in _FREE_WEBMAIL_DOMAINS))
            else sender_email
        )
        claimed_company_domain: str | None = None
        free_webmail_recruiter = False
        domain_source_email = (
            recruiter_email
            if is_recruitment_context
            else (
                program_domain_email
                if (
                    is_program_context
                    or (classification is not None and classification.category == ContextCategory.PHISHING_EMAIL)
                )
                else None
            )
        )
        used_body_author_domain = bool(
            domain_source_email and domain_source_email == corporate_body_author_email and domain_source_email != sender_email
        )
        if domain_source_email and "@" in domain_source_email:
            rec_dom = domain_source_email.split("@", 1)[1].lower()
            if rec_dom in _FREE_WEBMAIL_DOMAINS:
                if is_recruitment_context:
                    free_webmail_recruiter = True
            else:
                claimed_company_domain = extract_registrable_domain(rec_dom)
                if not claimed_organization:
                    org_label = claimed_company_domain.split(".", 1)[0].capitalize()
                    claimed_organization = org_label
                add_ev(
                    "claimed_company_domain",
                    claimed_company_domain,
                    domain_source_email,
                    "deterministic_regex" if used_body_author_domain else (
                        "dom_metadata" if sender_provenance == "gmail_dom_sender" else (
                            "structured_header" if sender_email else "deterministic_regex"
                        )
                    ),
                    "medium",
                    "body_mentioned_author_email" if used_body_author_domain else "sender_email",
                )
                identity_records.append(
                    IdentityClaimDTO(
                        role="claimed_organization",
                        identifier=claimed_company_domain,
                        display_name=claimed_organization or claimed_company,
                        provenance="body_author_email_domain" if used_body_author_domain else "sender_email_domain",
                        confidence="medium",
                        is_redacted=False,
                    )
                )

        # 3. Role, department, work mode, skills, experience (only when recruitment context is present)
        role_title: str | None = None
        department: str | None = None
        company_location: str | None = None
        work_mode = None
        employment_type = None
        skills_required: list[str] = []
        experience_required: str | None = None

        if is_recruitment_context:
            for pat in _ROLE_PATTERNS:
                m = pat.search(combined)
                if m:
                    candidate_role = m.group(1).strip(" .,-:|")
                    if (
                        len(candidate_role) >= 3
                        and not _GREETING_OR_PROMO_ROLE_RE.search(candidate_role)
                    ):
                        role_title = candidate_role
                        add_ev("role_title", role_title, m.group(0), "deterministic_regex", "medium", "body_text")
                        break

            dept_m = _DEPT_RE.search(combined)
            department = dept_m.group(1).strip() if dept_m else None

            loc_m = _LOC_RE.search(combined)
            company_location = loc_m.group(1).strip() if loc_m else None

            if re.search(r"(?i)\bremote\b", combined):
                work_mode = "remote"
            elif re.search(r"(?i)\bhybrid\b", combined):
                work_mode = "hybrid"
            elif re.search(r"(?i)\b(?:on[- ]?site|in[- ]?office)\b", combined):
                work_mode = "onsite"

            if re.search(r"(?i)\b(?:intern|internship|trainee)\b", combined):
                employment_type = "internship"
            elif re.search(r"(?i)\bfull[- ]?time\b", combined):
                employment_type = "full-time"
            elif re.search(r"(?i)\bpart[- ]?time\b", combined):
                employment_type = "part-time"
            elif re.search(r"(?i)\bcontract\b", combined):
                employment_type = "contract"

            skills_required = [
                skill for skill in _SKILLS_KNOWN if re.search(rf"(?i)\b{re.escape(skill)}\b", combined)
            ][:15]
            exp_m = _EXP_RE.search(combined)
            experience_required = exp_m.group(1).strip() if exp_m else None

        # 4. Structured Financial Claims + Recruitment Compensation (never assign rewards/fees to salary)
        financial_claims, illustrative_financial_claims = FinancialClaimExtractor().extract_partitioned(combined)
        stipend_or_salary: str | None = None
        currency: str | None = None
        payment_frequency: str | None = None
        if is_recruitment_context:
            inbound_claim = next(
                (fc for fc in financial_claims if fc.claim_type in {"internship_stipend", "salary"} and fc.amount),
                None,
            )
            if inbound_claim is not None:
                comp_hit = _COMPENSATION_RE.search(inbound_claim.supporting_text)
                stipend_or_salary = sanitize_compensation_display(
                    comp_hit.group(0).strip() if comp_hit else inbound_claim.amount
                )
                currency = inbound_claim.currency if stipend_or_salary else None
                if stipend_or_salary:
                    if re.search(r"(?i)(month|mo)", inbound_claim.supporting_text):
                        payment_frequency = "monthly"
                    elif re.search(r"(?i)(annum|year|yr|lpa)", inbound_claim.supporting_text):
                        payment_frequency = "annual"
                    elif re.search(r"(?i)week", inbound_claim.supporting_text):
                        payment_frequency = "weekly"
                    add_ev(
                        "stipend_or_salary",
                        stipend_or_salary,
                        inbound_claim.supporting_text,
                        "deterministic_regex",
                        "high",
                        "financial_extractor",
                    )
            else:
                comp_m = _COMPENSATION_RE.search(combined)
                if comp_m:
                    snippet_ctx = combined[max(0, comp_m.start() - 40) : min(len(combined), comp_m.end() + 40)]
                    if not re.search(r"(?i)\b(?:fee|fees|deposit|referral|reward|bonus|pay\s+to|ticket)\b", snippet_ctx):
                        validated_comp = sanitize_compensation_display(comp_m.group(0))
                        if validated_comp:
                            stipend_or_salary = validated_comp
                            add_ev("stipend_or_salary", stipend_or_salary, stipend_or_salary, "deterministic_regex", "high", "body_text")
                            if re.search(r"(?i)(?:(?<![A-Za-z0-9_])(?:rs\.?|inr|lpa)|₹)", stipend_or_salary):
                                currency = "INR"
                            elif "$" in stipend_or_salary or "usd" in stipend_or_salary.lower():
                                currency = "USD"
                            elif "€" in stipend_or_salary or "eur" in stipend_or_salary.lower():
                                currency = "EUR"
                            elif "£" in stipend_or_salary:
                                currency = "GBP"
                            if re.search(r"(?i)(month|mo)", stipend_or_salary):
                                payment_frequency = "monthly"
                            elif re.search(r"(?i)(annum|year|yr|lpa)", stipend_or_salary):
                                payment_frequency = "annual"
                            elif re.search(r"(?i)week", stipend_or_salary):
                                payment_frequency = "weekly"

        benefits = (
            [
                b
                for b, pat in (
                    ("certificate", r"(?i)\bcertificate\b"),
                    ("ppo", r"(?i)\b(?:ppo|pre[- ]placement\s+offer)\b"),
                    ("flexible_hours", r"(?i)\bflexible\s+hours\b"),
                    ("health_insurance", r"(?i)\bhealth\s+insurance\b"),
                )
                if re.search(pat, combined)
            ]
            if is_recruitment_context
            else []
        )

        # 5. Recruiter & Recruitment process
        recruiter_name: str | None = None
        if is_recruitment_context:
            for pat in _RECRUITER_NAME_PATTERNS:
                m = pat.search(combined)
                if m:
                    recruiter_name = m.group(1).strip()
                    add_ev("recruiter_name", recruiter_name, m.group(0), "deterministic_regex", "medium", "body_text")
                    break

        deadline_m = _DEADLINE_RE.search(combined)
        application_deadline = deadline_m.group(1).strip() if deadline_m else None

        has_guaranteed = bool(_MANIPULATION_PHRASE_PATTERNS[0][1].search(combined))
        has_urgency = bool(_MANIPULATION_PHRASE_PATTERNS[1][1].search(combined))
        has_perf_only = bool(_MANIPULATION_PHRASE_PATTERNS[2][1].search(combined))
        has_no_interview = bool(re.search(r"(?i)\b(?:no\s+interview|direct\s+(?:selection|joining))\b", combined))

        selection_process = None
        if has_no_interview or has_guaranteed:
            selection_process = "claims_direct_or_guaranteed_selection"
        elif re.search(r"(?i)\b(?:technical\s+interview|coding\s+round|hr\s+interview|assessment)\b", combined):
            selection_process = "interview_and_assessment"

        contact_channels = [
            ch
            for ch, pat in (
                ("email", r"@"),
                ("whatsapp", r"(?i)\bwhatsapp\b"),
                ("telegram", r"(?i)\btelegram\b"),
                ("linkedin", r"(?i)\blinkedin\b"),
                ("phone", r"(?:\+\d{1,3}[\s.-]?)?\b\d{10}\b"),
            )
            if re.search(pat, combined) or (ch == "email" and recruiter_email)
        ]

        # 6. Financial & sensitive info requests (gated appropriately on recruitment vs program fees)
        financial_requests: list[str] = []
        if is_recruitment_context:
            for label, pat in _FINANCIAL_PATTERNS:
                m = pat.search(combined)
                if m:
                    ctx_window = combined[max(0, m.start() - 40) : m.end()]
                    if not re.search(
                        r"(?i)\b(?:no|zero|never\s+(?:pay|ask\s+for|charge)|without)(?:\s+any)?\s+(?:registration|application|upfront|hidden|joining|training|security)?\s*(?:fee|fees|charges?|deposit)\b",
                        ctx_window,
                    ):
                        financial_requests.append(label)
                        add_ev("financial_requests", label, m.group(0), "deterministic_regex", "high", "body_text")
        else:
            for label, pat in _FINANCIAL_PATTERNS[3:]:
                m = pat.search(combined)
                if m:
                    financial_requests.append(label)
                    add_ev("financial_requests", label, m.group(0), "deterministic_regex", "high", "body_text")
        if any(fc.claim_type in {"task_activation_fee", "withdrawal_fee"} for fc in financial_claims) and "pay_to_secure" not in financial_requests:
            financial_requests.append("pay_to_secure")

        sensitive_requests: list[str] = []
        for label, pat in _SENSITIVE_REQUEST_PATTERNS:
            m = pat.search(combined)
            if m:
                sensitive_requests.append(label)
                add_ev("sensitive_info_requests", label, m.group(0), "deterministic_regex", "high", "body_text")

        requested_actions: list[str] = []
        if financial_requests:
            requested_actions.append("payment_or_fee_requested")
        if sensitive_requests:
            requested_actions.append("sensitive_credentials_or_id_requested")

        # 7. Application URLs, official website & careers page candidates
        application_urls: list[str] = []
        official_website_candidate: str | None = None
        careers_page_candidate: str | None = None

        def add_app_url(candidate: str) -> None:
            cleaned = refang_url(candidate.rstrip(".,;:!?)"))
            if cleaned not in application_urls and len(application_urls) < 10:
                application_urls.append(cleaned)

        promote_all_extracted_links = (
            envelope.provenance.source == IngestionSource.DOCUMENT_UPLOAD
            or envelope.input_type == InputType.EMAIL
        )
        for link in envelope.extracted_links:
            if (
                promote_all_extracted_links
                or _APP_URL_HINT_RE.search(link.url)
                or _APP_URL_HINT_RE.search(link.anchor_text or "")
            ):
                add_app_url(link.url)
            if re.search(r"(?i)/(careers?|jobs?)\b", link.url) and not careers_page_candidate:
                careers_page_candidate = link.url

        for raw_u in _URL_RE.findall(combined):
            add_app_url(raw_u)

        if envelope.primary_url and envelope.primary_url not in application_urls:
            if envelope.input_type.value in {"url", "page"}:
                add_app_url(envelope.primary_url)

        if envelope.provenance.page_url and not official_website_candidate:
            try:
                parsed_page = urlsplit(envelope.provenance.page_url)
                if parsed_page.scheme in {"http", "https"} and parsed_page.hostname:
                    page_reg = extract_registrable_domain(parsed_page.hostname)
                    _JOB_BOARD_DOMAINS = frozenset(
                        {
                            "internshala.com",
                            "linkedin.com",
                            "naukri.com",
                            "indeed.com",
                            "glassdoor.com",
                            "unstop.com",
                            "wellfound.com",
                            "greenhouse.io",
                            "lever.co",
                            "myworkdayjobs.com",
                            "ashbyhq.com",
                            "smartrecruiters.com",
                            "workable.com",
                        }
                    )
                    if (
                        page_reg not in _JOB_BOARD_DOMAINS
                        and claimed_company
                        and claimed_company.lower().replace(" ", "") in page_reg.replace("-", "")
                    ):
                        official_website_candidate = f"{parsed_page.scheme}://{parsed_page.netloc}/"
                        if not claimed_company_domain:
                            claimed_company_domain = page_reg
            except ValueError:
                pass

        if not official_website_candidate and claimed_company_domain:
            official_website_candidate = f"https://{claimed_company_domain}/"

        # 8. Merge AI-assisted extractions ONLY for missing fields (marked clearly as ai_assisted)
        ai_contradictions: list[str] = []
        if ai_result is not None and ai_result.used_ai and ai_result.output is not None:
            ai = ai_result.output
            if not claimed_company and ai.claimed_company:
                cleaned_company = sanitize_entity_text(ai.claimed_company)
                if cleaned_company:
                    claimed_company = cleaned_company
                    add_ev("claimed_company", claimed_company, claimed_company, "ai_assisted", "medium", "ai_extraction")
            if not claimed_company_domain and ai.claimed_company_domain:
                claimed_company_domain = ai.claimed_company_domain.lower()
                if not official_website_candidate:
                    official_website_candidate = f"https://{claimed_company_domain}/"
            if not role_title and ai.role_title:
                cleaned_role = sanitize_entity_text(ai.role_title, max_len=100)
                if cleaned_role:
                    role_title = cleaned_role
                    add_ev("role_title", role_title, role_title, "ai_assisted", "medium", "ai_extraction")
            if not stipend_or_salary and ai.stipend_or_salary:
                stipend_or_salary = sanitize_compensation_display(ai.stipend_or_salary)
            if not recruiter_name and ai.recruiter_name:
                recruiter_name = ai.recruiter_name
            if not work_mode and ai.work_mode:
                work_mode = ai.work_mode
            for req_act in ai.requested_actions:
                if req_act not in requested_actions and len(requested_actions) < 20:
                    requested_actions.append(req_act)
            ai_contradictions = list(ai.contradiction_notes)

        has_header_auth_pass = bool(
            headers
            and re.search(r"(?i)Authentication-Results\s*:[^\r\n]*\b(?:dkim=pass|spf=pass|dmarc=pass)\b", headers)
        )
        semantic_result = SemanticFraudAnalyzer().analyze(
            envelope=envelope,
            text=combined,
            financial_claims=financial_claims,
            claimed_company=claimed_company,
            claimed_domain=claimed_company_domain,
            sender_email=recorded_sender_email,
            extracted_urls=application_urls,
            has_from_reply_mismatch=from_reply_mismatch,
            has_header_auth_pass=has_header_auth_pass,
            ai_result=ai_result,
        )
        if any(s.signal_type == "urgency_pressure" for s in semantic_result.manipulation_signals):
            has_urgency = True
        if any(s.signal_type == "guaranteed_selection_pressure" for s in semantic_result.manipulation_signals):
            has_guaranteed = True
        if (
            semantic_result.has_identity_harvesting_risk
            or (
                ai_result is not None
                and ai_result.used_ai
                and ai_result.output is not None
                and bool(ai_result.output.identity_harvest_cues)
            )
        ) and "identity_document_request" not in sensitive_requests:
            sensitive_requests.append("identity_document_request")
            if "sensitive_credentials_or_id_requested" not in requested_actions:
                requested_actions.append("sensitive_credentials_or_id_requested")

        claims = ClaimsDTO(
            claimed_company=claimed_company,
            claimed_organization=claimed_organization,
            claimed_company_domain=claimed_company_domain,
            company_location=company_location,
            role_title=role_title,
            department=department,
            employment_type=employment_type,
            work_mode=work_mode,  # type: ignore[arg-type]
            skills_required=skills_required,
            experience_required=experience_required,
            stipend_or_salary=stipend_or_salary,
            currency=currency,
            payment_frequency=payment_frequency,
            benefits=benefits,
            recruiter_name=recruiter_name,
            sender_name=sender_name,
            sender_email=recorded_sender_email,
            reply_to_email=reply_to_email,
            application_deadline=application_deadline,
            selection_process=selection_process,
            contact_channels=contact_channels,
            requested_actions=requested_actions,
            financial_requests=financial_requests,
            financial_claims=financial_claims,
            illustrative_financial_claims=illustrative_financial_claims,
            identity_records=identity_records,
            sensitive_info_requests=sensitive_requests,
            application_urls=application_urls,
            source_platform=envelope.provenance.platform_hint or envelope.provenance.source.value,
            claim_evidences=evidences,
            identity_data_requests=semantic_result.identity_data_requests,
            manipulation_signals=semantic_result.manipulation_signals,
            contextual_contradictions=semantic_result.contextual_contradictions,
            semantic_limitations=semantic_result.semantic_limitations,
        )

        return OpportunityExtractionResult(
            claims=claims,
            raw_text=combined,
            official_website_candidate=official_website_candidate,
            careers_page_candidate=careers_page_candidate,
            free_webmail_recruiter=free_webmail_recruiter,
            has_guaranteed_selection=has_guaranteed,
            has_urgency_pressure=has_urgency,
            has_performance_only_comp=has_perf_only,
            has_no_interview_claim=has_no_interview,
            from_reply_to_mismatch=from_reply_mismatch,
            ai_contradictions=ai_contradictions,
        )

    @staticmethod
    def _normalize_email(raw: str | None) -> str | None:
        if not raw:
            return None
        _, addr = email.utils.parseaddr(raw)
        addr = addr.strip().lower()
        return addr if "@" in addr else None

    @staticmethod
    def _extract_header_email(raw_headers: str, header_name: str) -> str | None:
        m = re.search(rf"(?im)^{re.escape(header_name)}\s*:\s*([^\r\n]+)", raw_headers)
        if not m:
            return None
        _, addr = email.utils.parseaddr(m.group(1))
        addr = addr.strip().lower()
        return addr if "@" in addr else None
