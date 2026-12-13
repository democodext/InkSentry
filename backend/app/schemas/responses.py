"""Strict Pydantic v2 response, evidence ledger, and verification contracts."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import TYPE_CHECKING, Literal
from uuid import UUID, uuid4

if TYPE_CHECKING:
    from app.schemas.document_research import DocumentVerificationDTO

from pydantic import AliasChoices, BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import (
    CheckCoverageStatus,
    ContextCategory,
    EvidenceStrength,
    InputType,
    RiskStatus,
    Severity,
    SourceType,
    UserAssertionVerdict,
    VerificationStatus,
)


class StrictSchema(BaseModel):
    """Base schema enforcing strict field validation and rejecting unknown fields."""

    model_config = ConfigDict(
        extra="forbid",
        str_strip_whitespace=True,
        frozen=False,
        populate_by_name=True,
    )


class ClaimEvidenceDTO(StrictSchema):
    """Provenance attached to an extracted opportunity claim."""

    field_name: str = Field(min_length=1, max_length=64)
    value: str = Field(min_length=1, max_length=500)
    evidence_text: str = Field(min_length=1, max_length=500)
    extraction_method: Literal["deterministic_regex", "structured_header", "dom_metadata", "ai_assisted"]
    confidence: Literal["high", "medium", "low"]
    source_context: str = Field(min_length=1, max_length=120)


FinancialClaimType = Literal[
    "salary",
    "internship_stipend",
    "referral_reward",
    "program_fee",
    "registration_fee",
    "training_fee",
    "refundable_deposit",
    "non_refundable_deposit",
    "commission",
    "application_fee",
    "security_deposit",
    "task_activation_fee",
    "withdrawal_fee",
    "payment_deadline",
    "installment_schedule",
]


class FinancialClaimDTO(StrictSchema):
    """Structured financial claim with payment direction, conditions, and provenance."""

    claim_type: FinancialClaimType
    amount: str | None = Field(default=None, max_length=64)
    currency: str | None = Field(default=None, max_length=16)
    payment_direction: Literal[
        "inbound_to_user",
        "outbound_from_user",
        "conditional_reward",
        "schedule_or_deadline",
        "unknown",
    ] = "unknown"
    payment_purpose: str = Field(min_length=1, max_length=200)
    beneficiary: str | None = Field(default=None, max_length=200)
    payment_recipient: str | None = Field(default=None, max_length=200)
    payment_method: str | None = Field(default=None, max_length=64)
    payment_timing: Literal[
        "before_interview",
        "before_offer",
        "at_registration",
        "before_withdrawal",
        "during_task",
        "after_joining",
        "installment_later",
        "unspecified",
    ] = "unspecified"
    condition: str | None = Field(default=None, max_length=200)
    refundability: Literal["refundable", "non_refundable", "unknown"] = "unknown"
    refund_claim: str | None = Field(default=None, max_length=200)
    supporting_text: str = Field(min_length=1, max_length=400)
    source_sentence: str | None = Field(default=None, max_length=400)
    source_span: str | None = Field(default=None, max_length=400)
    claim_scope: Literal["primary_message", "illustrative_example"] = "primary_message"
    extraction_method: Literal[
        "deterministic_regex",
        "deterministic_semantic",
        "ai_structured",
        "merged",
    ] = "deterministic_semantic"
    confidence: Literal["high", "medium", "low"] = "medium"
    provenance: str | None = Field(default=None, max_length=200)
    source_reference: str = Field(min_length=1, max_length=120)
    evidence_strength: EvidenceStrength = EvidenceStrength.MODERATE


class IdentityClaimDTO(StrictSchema):
    """Provenance-backed identity record distinguishing sender, recipient, owner, and organization."""

    role: Literal[
        "sender",
        "outer_sender",
        "forwarded_author",
        "body_mentioned_author",
        "recipient",
        "account_owner",
        "recruiter",
        "claimed_organization",
        "verified_organization",
        "message_author",
    ]
    identifier: str | None = Field(default=None, max_length=320)
    display_name: str | None = Field(default=None, max_length=200)
    provenance: str = Field(min_length=1, max_length=120)
    confidence: Literal["high", "medium", "low"] = "medium"
    is_redacted: bool = False


class IdentityDataRequestDTO(StrictSchema):
    """Context-aware representation of identity, KYC, or financial document requests."""

    requested_items: list[str] = Field(default_factory=list, max_length=20)
    request_purpose: str | None = Field(default=None, max_length=200)
    requester: str | None = Field(default=None, max_length=200)
    process_stage: Literal[
        "unsolicited_initial",
        "pre_interview_application",
        "post_offer_verified_onboarding",
        "post_offer_unverified",
        "unknown",
    ] = "unknown"
    proportionate: bool = False
    independently_verifiable: bool = False
    risk_cues: list[str] = Field(default_factory=list, max_length=12)
    risk_level: Literal["low", "medium", "high"] = "medium"
    source_span: str = Field(min_length=1, max_length=400)
    provenance: str = Field(min_length=1, max_length=120)


class ManipulationSignalDTO(StrictSchema):
    """Typed semantic manipulation, task-scam, or coercion indicator."""

    signal_type: Literal[
        "telegram_task_recruitment",
        "pay_to_unlock_task",
        "withdrawal_restriction",
        "guaranteed_selection_pressure",
        "urgency_pressure",
        "refundable_deposit_manipulation",
        "upfront_fee_before_interview",
        "impersonation_or_mismatch",
        "multilingual_coercion",
    ]
    description: str = Field(min_length=1, max_length=300)
    language: Literal["en", "hi_hinglish", "mixed"] = "en"
    severity: Severity = Severity.MEDIUM
    source_span: str = Field(min_length=1, max_length=400)
    extraction_method: Literal["deterministic_semantic", "ai_structured", "merged"] = "deterministic_semantic"
    confidence: Literal["high", "medium", "low"] = "medium"
    provenance: str = Field(min_length=1, max_length=120)


class ContextualContradictionDTO(StrictSchema):
    """Explicit semantic contradiction detected between claims in a message."""

    contradiction_type: str = Field(min_length=1, max_length=80)
    description: str = Field(min_length=1, max_length=320)
    supporting_spans: list[str] = Field(default_factory=list, max_length=5)
    severity: Severity = Severity.MEDIUM


class ClaimsDTO(StrictSchema):
    """Structured claims extracted from an email, opportunity, page, or URL context."""

    claimed_company: str | None = Field(default=None, max_length=256)
    claimed_organization: str | None = Field(default=None, max_length=256)
    claimed_company_domain: str | None = Field(default=None, max_length=255)
    company_location: str | None = Field(default=None, max_length=200)
    role_title: str | None = Field(default=None, max_length=256)
    department: str | None = Field(default=None, max_length=128)
    employment_type: str | None = Field(default=None, max_length=64)
    work_mode: Literal["remote", "hybrid", "onsite"] | None = None
    skills_required: list[str] = Field(default_factory=list, max_length=25)
    experience_required: str | None = Field(default=None, max_length=128)
    stipend_or_salary: str | None = Field(default=None, max_length=128)
    currency: str | None = Field(default=None, max_length=16)
    payment_frequency: str | None = Field(default=None, max_length=32)
    benefits: list[str] = Field(default_factory=list, max_length=15)
    recruiter_name: str | None = Field(default=None, max_length=200)
    sender_name: str | None = Field(default=None, max_length=200)
    sender_email: str | None = Field(default=None, max_length=320)
    reply_to_email: str | None = Field(default=None, max_length=320)
    application_deadline: str | None = Field(default=None, max_length=128)
    selection_process: str | None = Field(default=None, max_length=256)
    contact_channels: list[str] = Field(default_factory=list, max_length=20)
    requested_actions: list[str] = Field(default_factory=list, max_length=20)
    financial_requests: list[str] = Field(default_factory=list, max_length=20)
    financial_claims: list[FinancialClaimDTO] = Field(default_factory=list, max_length=30)
    illustrative_financial_claims: list[FinancialClaimDTO] = Field(default_factory=list, max_length=30)
    identity_records: list[IdentityClaimDTO] = Field(default_factory=list, max_length=20)
    sensitive_info_requests: list[str] = Field(default_factory=list, max_length=20)
    application_urls: list[str] = Field(default_factory=list, max_length=20)
    source_platform: str | None = Field(default=None, max_length=64)
    claim_evidences: list[ClaimEvidenceDTO] = Field(default_factory=list, max_length=50)
    identity_data_requests: list[IdentityDataRequestDTO] = Field(default_factory=list, max_length=10)
    manipulation_signals: list[ManipulationSignalDTO] = Field(default_factory=list, max_length=15)
    contextual_contradictions: list[ContextualContradictionDTO] = Field(default_factory=list, max_length=10)
    semantic_limitations: list[str] = Field(default_factory=list, max_length=10)


class ContextClassificationDTO(StrictSchema):
    """ContextClassifier output explaining how submitted content was categorized."""

    category: ContextCategory
    confidence: Literal["high", "medium", "low"]
    is_recruitment_related: bool = False
    communication_style: Literal["advertisement_post", "direct_message", "email", "web_page", "unknown"] = "unknown"
    contains_application_link: bool = False
    reasons: list[str] = Field(default_factory=list, max_length=15)
    method: Literal["deterministic", "deterministic_plus_ai"] = "deterministic"


VerificationAxisState = Literal["verified", "unverified", "contradicted", "unavailable"]


class VerificationBreakdownDTO(StrictSchema):
    """Explicit separation between domain existence and message/beneficiary authenticity."""

    domain_exists: VerificationAxisState = "unavailable"
    organization_identity_corroborated: VerificationAxisState = "unavailable"
    sender_domain_authenticated: VerificationAxisState = "unavailable"
    message_sender_authorized: VerificationAxisState = "unavailable"
    specific_program_verified: VerificationAxisState = "unavailable"
    payment_beneficiary_verified: VerificationAxisState = "unavailable"


class CompanyVerificationDTO(StrictSchema):
    """Independent company corroboration outcome (distinct from recruiter verification)."""

    status: VerificationStatus
    claimed_company: str | None = Field(default=None, max_length=256)
    official_website: str | None = Field(default=None, max_length=2048)
    careers_page_url: str | None = Field(default=None, max_length=2048)
    verified_claims: list[str] = Field(default_factory=list, max_length=20)
    unverified_claims: list[str] = Field(default_factory=list, max_length=20)
    contradictions: list[str] = Field(default_factory=list, max_length=20)
    sources_checked: list[str] = Field(default_factory=list, max_length=20)
    sources_unavailable: list[str] = Field(default_factory=list, max_length=20)
    limitations: list[str] = Field(default_factory=list, max_length=20)
    verification_breakdown: VerificationBreakdownDTO | None = None


class RecruiterVerificationDTO(StrictSchema):
    """Independent recruiter corroboration outcome."""

    status: VerificationStatus
    recruiter_name: str | None = Field(default=None, max_length=200)
    recruiter_email: str | None = Field(default=None, max_length=320)
    recruiter_domain: str | None = Field(default=None, max_length=255)
    reasons: list[str] = Field(default_factory=list, max_length=20)
    sources_checked: list[str] = Field(default_factory=list, max_length=20)
    sources_unavailable: list[str] = Field(default_factory=list, max_length=20)
    limitations: list[str] = Field(default_factory=list, max_length=20)


class EmailAttachmentMetaDTO(StrictSchema):
    """Non-executable attachment metadata inspected during email analysis."""

    filename: str = Field(min_length=1, max_length=255)
    mime_type: str | None = Field(default=None, max_length=128)
    size_bytes: int | None = Field(default=None, ge=0)


class EmailAuthSummaryDTO(StrictSchema):
    """Transparent email authentication & header consistency summary."""

    spf_header_result: Literal["pass", "fail", "softfail", "neutral", "none", "unavailable"] = "unavailable"
    dkim_header_result: Literal["pass", "fail", "none", "unavailable"] = "unavailable"
    dmarc_header_result: Literal["pass", "fail", "bestguesspass", "none", "unavailable"] = "unavailable"
    dkim_signature_present: bool = False
    dkim_signing_domain: str | None = Field(default=None, max_length=255)
    dns_spf_policy_present: bool | None = None
    dns_dmarc_policy: str | None = Field(default=None, max_length=32)
    from_domain: str | None = Field(default=None, max_length=255)
    reply_to_domain: str | None = Field(default=None, max_length=255)
    return_path_domain: str | None = Field(default=None, max_length=255)
    received_hop_count: int = Field(default=0, ge=0)
    from_reply_to_mismatch: bool = False
    provider_reported_sources: list[str] = Field(default_factory=list, max_length=15)
    independently_checked_dns: list[str] = Field(default_factory=list, max_length=15)
    unavailable_checks: list[str] = Field(default_factory=list, max_length=15)
    attachments: list[EmailAttachmentMetaDTO] = Field(default_factory=list, max_length=20)
    alignment_notes: list[str] = Field(default_factory=list, max_length=15)


class DocumentPageCoverageDTO(StrictSchema):
    """Per-page extraction and OCR coverage telemetry."""

    page_number: int = Field(ge=1)
    method: Literal["native_text", "ocr", "native_plus_ocr", "docx_xml", "plain_text", "empty"]
    extracted_chars: int = Field(ge=0)
    ocr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    status: CheckCoverageStatus


class DocumentAnalysisDTO(StrictSchema):
    """Structured metadata and coverage report for uploaded documents and images."""

    filename: str = Field(min_length=1, max_length=255)
    document_type: Literal["pdf", "txt", "docx", "jpg", "jpeg", "png"]
    file_size_bytes: int = Field(ge=0)
    page_count: int | None = Field(default=None, ge=0)
    extracted_chars: int = Field(ge=0)
    extraction_coverage: Literal["full", "partial", "empty"]
    ocr_performed: bool = False
    ocr_provider: str | None = Field(default=None, max_length=64)
    ocr_coverage: Literal["not_needed", "full", "partial", "unavailable", "failed"] = "not_needed"
    ocr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    extracted_urls_count: int = Field(default=0, ge=0)
    qr_contents: list[str] = Field(default_factory=list, max_length=20)
    page_coverage: list[DocumentPageCoverageDTO] = Field(default_factory=list, max_length=25)
    warnings: list[str] = Field(default_factory=list, max_length=20)


class GmailStatusResponse(StrictSchema):
    """Safe Gmail connection status (never contains tokens)."""

    configured: bool
    connected: bool
    account_email: str | None = None
    scope: str | None = None
    permissions_summary: str
    oauth_setup_required: bool


class GmailConnectResponse(StrictSchema):
    """Google OAuth authorization start payload."""

    authorization_url: str
    state: str
    scope: str
    permissions_disclosure: str


class GmailDisconnectResponse(StrictSchema):
    """Result of disconnecting and revoking Gmail tokens."""

    disconnected: bool
    revoked_remotely: bool


class GmailMessageSummaryDTO(StrictSchema):
    """User-selectable Gmail message metadata."""

    message_id: str
    thread_id: str | None = None
    subject: str
    sender: str
    date: str | None = None
    snippet: str


class GmailMessagesResponse(StrictSchema):
    """List of recent Gmail message summaries for user selection."""

    account_email: str | None = None
    messages: list[GmailMessageSummaryDTO] = Field(default_factory=list)


class FindingDTO(StrictSchema):
    """Individual Evidence Ledger entry contributing to a scan report."""

    finding_id: UUID = Field(default_factory=uuid4)
    signal_code: str = Field(
        min_length=2,
        max_length=64,
        pattern=r"^[A-Z0-9_]+$",
        validation_alias=AliasChoices("signal_code", "code"),
    )
    title: str = Field(min_length=1, max_length=160)
    description: str = Field(min_length=1, max_length=1000)
    severity: Severity
    evidence_strength: EvidenceStrength
    source_type: SourceType
    source_reference: str = Field(min_length=1, max_length=160)
    observed_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    method: str = Field(default="deterministic_rule", min_length=1, max_length=80)
    verification_method: str | None = Field(default=None, max_length=80)
    confidence: Literal["high", "medium", "low"] | None = None
    limitations: list[str] = Field(default_factory=list, max_length=10)
    provider: str | None = Field(default=None, max_length=64)
    indicator_type: Literal["url", "domain", "ip", "certificate", "path_pattern", "campaign", "other"] | None = None
    indicator_value: str | None = Field(default=None, max_length=320)
    match_category: str | None = Field(default=None, max_length=100)
    freshness: Literal["live", "cached_fresh", "cached_stale", "historical", "unknown"] | None = None
    coverage: CheckCoverageStatus = CheckCoverageStatus.COMPLETED
    correlation_group: str = Field(min_length=2, max_length=64, default="ungrouped")
    recommended_action: str | None = Field(default=None, max_length=500)

    @property
    def code(self) -> str:
        """Backward-compatible alias for signal_code."""
        return self.signal_code

    @field_validator("observed_at", "checked_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class DomainReputationDTO(StrictSchema):
    """Domain reputation, infrastructure history, and compromised-path assessment."""

    registrable_domain: str = Field(min_length=1, max_length=255)
    domain_age_days: int | None = Field(default=None, ge=0)
    has_spf: bool | None = None
    has_mx: bool | None = None
    uses_https: bool | None = None
    infrastructure_drift_detected: bool = False
    compromised_path_suspected: bool = False
    shared_hosting_detected: bool = False
    prior_observations_count: int = Field(default=0, ge=0)
    notes: list[str] = Field(default_factory=list, max_length=12)


class ThreatCampaignHintDTO(StrictSchema):
    """Lightweight correlation link connecting domains, IPs, feeds, or campaigns."""

    relationship_type: Literal[
        "domain_to_ip",
        "domain_to_redirect",
        "domain_to_threat_feed",
        "domain_to_campaign",
        "shared_infrastructure_context",
    ]
    target_value: str = Field(min_length=1, max_length=255)
    campaign_id: str | None = Field(default=None, max_length=120)
    provider: str | None = Field(default=None, max_length=64)
    confidence: Literal["high", "medium", "low"] = "medium"
    shared_infrastructure_only: bool = False
    observed_at: datetime | None = None


class UrlScanDTO(StrictSchema):
    """Per-URL analysis summary produced by the shared URL threat intelligence pipeline."""

    raw_url: str = Field(min_length=1, max_length=2048)
    normalized_url: str | None = Field(default=None, max_length=2048)
    registrable_domain: str | None = Field(default=None, max_length=255)
    is_idn_punycode: bool = False
    redirect_chain: list[str] = Field(default_factory=list, max_length=10)
    final_url: str | None = Field(default=None, max_length=2048)
    final_domain: str | None = Field(default=None, max_length=255)
    threat_intel_hits: list[str] = Field(default_factory=list, max_length=20)
    dns_resolved: bool = False
    domain_age_days: int | None = Field(default=None, ge=0)
    url_status: RiskStatus
    destination_kind: Literal[
        "official_portal",
        "enterprise_ats",
        "google_forms",
        "third_party_form",
        "unknown_destination",
    ] | None = None
    is_user_content_hosting: bool = False
    finding_codes: list[str] = Field(default_factory=list, max_length=50)
    reputation: DomainReputationDTO | None = None
    campaign_hints: list[ThreatCampaignHintDTO] = Field(default_factory=list, max_length=10)


class CheckCoverageDTO(StrictSchema):
    """Explicit execution coverage and applicability metadata for an individual check."""

    check_name: str = Field(min_length=1, max_length=120)
    category: Literal[
        "url_normalization",
        "threat_intel",
        "dns_rdap",
        "redirect_analysis",
        "domain_reputation",
        "campaign_correlation",
        "content_analysis",
        "entity_verification",
        "email_authentication",
        "document_extraction",
        "document_verification",
        "live_research",
        "ai_extraction",
        "policy_engine",
    ]
    status: CheckCoverageStatus
    applicable: bool = True
    detail: str | None = Field(default=None, max_length=300)


class RiskReportResponse(StrictSchema):
    """Unified evidence-based analysis report returned across all inkSentry sources."""

    scan_id: UUID = Field(default_factory=uuid4)
    input_type: InputType
    context_category: ContextCategory = ContextCategory.UNKNOWN_CONTENT
    classification: ContextClassificationDTO | None = None
    status: RiskStatus
    summary: str = Field(min_length=1, max_length=2000)
    claims: ClaimsDTO = Field(default_factory=ClaimsDTO)
    company_verification: CompanyVerificationDTO | None = None
    recruiter_verification: RecruiterVerificationDTO | None = None
    email_auth: EmailAuthSummaryDTO | None = None
    document_analysis: DocumentAnalysisDTO | None = None
    document_verification: "DocumentVerificationDTO | None" = None
    findings: list[FindingDTO] = Field(default_factory=list, max_length=100)
    urls: list[UrlScanDTO] = Field(default_factory=list, max_length=20)
    checks_performed: list[str] = Field(default_factory=list, max_length=50)
    checks_not_performed: list[str] = Field(default_factory=list, max_length=50)
    check_coverage: list[CheckCoverageDTO] = Field(default_factory=list, max_length=60)
    coverage_ratio: float | None = Field(default=None, ge=0.0, le=1.0)
    confidence_limitations: list[str] = Field(
        default_factory=list,
        max_length=30,
        validation_alias=AliasChoices("confidence_limitations", "limitations"),
    )
    recommended_action: str = Field(min_length=1, max_length=1000)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("checked_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class ErrorDetailDTO(StrictSchema):
    """Field-level validation or error detail."""

    field: str = Field(min_length=1, max_length=128)
    issue: str = Field(min_length=1, max_length=256)


class ErrorBodyDTO(StrictSchema):
    """Standardized error body."""

    code: str = Field(min_length=2, max_length=64)
    message: str = Field(min_length=1, max_length=500)
    correlation_id: str = Field(min_length=1, max_length=64)
    details: list[ErrorDetailDTO] = Field(default_factory=list, max_length=50)


class ErrorResponse(StrictSchema):
    """Top-level standardized error envelope."""

    error: ErrorBodyDTO


class ThreatIntelHealthDTO(StrictSchema):
    """Non-sensitive threat-intelligence component readiness."""

    configured_providers: int = Field(ge=0)
    mode: Literal["disabled", "enabled"]


class AIExtractionHealthDTO(StrictSchema):
    """Non-sensitive AI extraction component readiness."""

    provider: str = Field(min_length=1, max_length=64)
    fallback_mode: Literal["deterministic_ready"] = "deterministic_ready"


class HealthComponentsDTO(StrictSchema):
    """Subsystem readiness map for /api/v1/health."""

    database: Literal["ready", "unavailable"]
    threat_intel: ThreatIntelHealthDTO
    ai_extraction: AIExtractionHealthDTO


class HealthResponse(StrictSchema):
    """Response contract for GET /api/v1/health."""

    status: Literal["ok", "degraded"]
    service: str = Field(min_length=1, max_length=64)
    version: str = Field(min_length=1, max_length=32)
    timestamp: datetime
    components: HealthComponentsDTO


class UserReportAssertionRequest(StrictSchema):
    """User-submitted assessment attached to a scan without modifying verified intelligence."""

    scan_id: UUID
    verdict: UserAssertionVerdict
    context_category: ContextCategory | None = None
    note: str | None = Field(default=None, max_length=300)


class UserReportAssertionDTO(StrictSchema):
    """Stored user assertion strictly separated from automated ThreatIntel evidence."""

    assertion_id: UUID = Field(default_factory=uuid4)
    scan_id: UUID
    verdict: UserAssertionVerdict
    source_type: Literal["user_assertion"] = "user_assertion"
    is_independently_verified: Literal[False] = False
    note: str | None = Field(default=None, max_length=300)
    reported_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    disclaimer: str = (
        "Recorded as a user assertion only; not independently verified threat intelligence "
        "and does not automatically classify a target as KNOWN MALICIOUS."
    )

    @field_validator("reported_at")
    @classmethod
    def _ensure_utc_reported(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


from app.schemas.document_research import DocumentVerificationDTO  # noqa: E402, F401

RiskReportResponse.model_rebuild()
