"""Shared enumerations for the inkSentry API, ingestion, evidence ledger, and risk engine."""

from enum import StrEnum


class RiskStatus(StrEnum):
    """Five-tier transparent risk classification statuses."""

    KNOWN_MALICIOUS = "KNOWN MALICIOUS"
    HIGH_RISK_SUSPICIOUS = "HIGH RISK / SUSPICIOUS"
    NEEDS_VERIFICATION = "NEEDS VERIFICATION"
    NO_KNOWN_THREAT_DETECTED = "NO KNOWN THREAT DETECTED"
    UNABLE_TO_VERIFY = "UNABLE TO VERIFY"


class InputType(StrEnum):
    """Module input types."""

    URL = "url"
    EMAIL = "email"
    OPPORTUNITY = "opportunity"
    JOB_OPPORTUNITY = "job_opportunity"
    INTERNSHIP_OPPORTUNITY = "internship_opportunity"
    RECRUITMENT_MESSAGE = "recruitment_message"
    PAGE = "page"
    TEXT = "text"


class ContextCategory(StrEnum):
    """Universal content categories produced by the Context Classifier."""

    URL = "url"
    WEBSITE = "website"
    EMAIL_INBOX = "email_inbox"
    TRANSACTIONAL_EMAIL = "transactional_email"
    EVENT_CONFIRMATION = "event_confirmation"
    NEWSLETTER = "newsletter"
    MARKETING_MESSAGE = "marketing_message"
    REFERRAL_PROGRAM = "referral_program"
    PAID_TRAINING_PROGRAM = "paid_training_program"
    EDUCATIONAL_PROMOTION = "educational_promotion"
    PHISHING_EMAIL = "phishing_email"
    JOB_OPPORTUNITY = "job_opportunity"
    INTERNSHIP_OPPORTUNITY = "internship_opportunity"
    RECRUITMENT_MESSAGE = "recruitment_message"
    EMAIL = "email"
    GENERAL_TEXT = "general_text"
    GENERAL_SUSPICIOUS_CONTENT = "general_suspicious_content"
    UNKNOWN = "unknown"
    UNKNOWN_CONTENT = "unknown_content"


class IngestionSource(StrEnum):
    """Provenance of how content entered the universal ingestion gateway."""

    BROWSER_PAGE = "browser_page"
    BROWSER_LINK = "browser_link"
    BROWSER_SELECTION = "browser_selection"
    CONTEXT_MENU = "context_menu"
    MANUAL_PASTE = "manual_paste"
    GMAIL_OAUTH = "gmail_oauth"
    DOCUMENT_UPLOAD = "document_upload"
    API_DIRECT = "api_direct"


class CheckCoverageStatus(StrEnum):
    """Coverage state for a detection method or evidence finding."""

    COMPLETED = "completed"
    PARTIAL = "partial"
    SKIPPED = "skipped"
    UNAVAILABLE = "unavailable"
    FAILED = "failed"


class Severity(StrEnum):
    """Finding severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class EvidenceStrength(StrEnum):
    """Evidence strength ratings (no uncalibrated numerical probabilities)."""

    STRONG = "Strong"
    MODERATE = "Moderate"
    WEAK = "Weak"


class SourceType(StrEnum):
    """Origin category of an individual finding."""

    THREAT_INTEL = "threat_intel"
    DNS_RDAP = "dns_rdap"
    REDIRECT_TRACER = "redirect_tracer"
    DETERMINISTIC_RULE = "deterministic_rule"
    EMAIL_AUTH = "email_auth"
    AI_EXTRACTOR = "ai_extractor"
    OFFICIAL_CORROBORATION = "official_corroboration"
    SYSTEM_COVERAGE = "system_coverage"


class VerificationStatus(StrEnum):
    """Corroboration statuses for separate company and recruiter verification."""

    CORROBORATED = "CORROBORATED"
    PARTIALLY_CORROBORATED = "PARTIALLY_CORROBORATED"
    UNVERIFIED = "UNVERIFIED"
    CONTRADICTED = "CONTRADICTED"
    UNABLE_TO_VERIFY = "UNABLE_TO_VERIFY"


class UserAssertionVerdict(StrEnum):
    """User-submitted assessment stored strictly separately from verified intelligence."""

    LOOKS_LEGITIMATE = "looks_legitimate"
    SUSPICIOUS = "suspicious"
    CONFIRMED_FRAUDULENT = "confirmed_fraudulent"
