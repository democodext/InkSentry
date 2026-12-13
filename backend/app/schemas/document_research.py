"""Strict Pydantic schemas for structured document claims and live deep research verification."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import CheckCoverageStatus, Severity, VerificationStatus
from app.schemas.responses import CheckCoverageDTO, StrictSchema


class ClaimProvenanceDTO(StrictSchema):
    """Exact source span, page, confidence, and extraction provenance for one document claim."""

    claim_id: str = Field(min_length=2, max_length=64)
    field_name: str = Field(min_length=1, max_length=80)
    value: str = Field(min_length=1, max_length=400)
    source_text: str = Field(min_length=1, max_length=500)
    page_number: int | None = Field(default=None, ge=1)
    bounding_box: list[int] | None = Field(default=None, max_length=4)
    extraction_method: str = Field(min_length=1, max_length=64)
    ocr_confidence: float | None = Field(default=None, ge=0.0, le=1.0)
    claim_confidence: Literal["high", "medium", "low"] = "medium"
    is_ai_extracted: bool = False


class DocumentOrganizationClaimsDTO(StrictSchema):
    """Organization identity claims extracted from an uploaded document."""

    claimed_company_name: str | None = Field(default=None, max_length=256)
    legal_company_name: str | None = Field(default=None, max_length=256)
    company_domain: str | None = Field(default=None, max_length=255)
    company_registration_number: str | None = Field(default=None, max_length=128)
    country: str | None = Field(default=None, max_length=100)
    jurisdiction: str | None = Field(default=None, max_length=128)
    claimed_address: str | None = Field(default=None, max_length=400)
    parent_organization: str | None = Field(default=None, max_length=256)


class DocumentIssuerClaimsDTO(StrictSchema):
    """Certificate or offer issuer identity and accreditation claims."""

    certificate_issuer: str | None = Field(default=None, max_length=256)
    issuer_domain: str | None = Field(default=None, max_length=255)
    issuer_designation: str | None = Field(default=None, max_length=200)
    claimed_relationship: str | None = Field(default=None, max_length=256)
    accreditation_or_licensing_body: str | None = Field(default=None, max_length=256)


class DocumentArtifactClaimsDTO(StrictSchema):
    """Document-level identifiers, dates, QR codes, URLs, and program details."""

    document_type: Literal[
        "certificate",
        "offer_letter",
        "internship_letter",
        "experience_letter",
        "invoice_or_fee_receipt",
        "general_document",
    ] = "general_document"
    certificate_or_reference_id: str | None = Field(default=None, max_length=160)
    issue_date: str | None = Field(default=None, max_length=64)
    expiry_date: str | None = Field(default=None, max_length=64)
    recipient_name: str | None = Field(default=None, max_length=200)
    signature_claims: list[str] = Field(default_factory=list, max_length=10)
    qr_code_contents: list[str] = Field(default_factory=list, max_length=20)
    embedded_urls: list[str] = Field(default_factory=list, max_length=50)
    program_or_employment_details: str | None = Field(default=None, max_length=500)


class StructuredDocumentClaimsDTO(StrictSchema):
    """Complete structured document claim payload with provenance."""

    organization: DocumentOrganizationClaimsDTO = Field(
        default_factory=DocumentOrganizationClaimsDTO
    )
    issuer: DocumentIssuerClaimsDTO = Field(default_factory=DocumentIssuerClaimsDTO)
    document: DocumentArtifactClaimsDTO = Field(default_factory=DocumentArtifactClaimsDTO)
    provenance: list[ClaimProvenanceDTO] = Field(default_factory=list, max_length=60)
    pii_redacted_count: int = Field(default=0, ge=0)
    prompt_injection_signals: list[str] = Field(default_factory=list, max_length=20)


class DocumentAIStructuredClaimsSchema(BaseModel):
    """Strict schema if optional AI extraction augments deterministic document claim parsing."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    claimed_company_name: str | None = Field(default=None, max_length=256)
    legal_company_name: str | None = Field(default=None, max_length=256)
    company_domain: str | None = Field(default=None, max_length=255)
    company_registration_number: str | None = Field(default=None, max_length=128)
    country: str | None = Field(default=None, max_length=100)
    jurisdiction: str | None = Field(default=None, max_length=128)
    parent_organization: str | None = Field(default=None, max_length=256)
    certificate_issuer: str | None = Field(default=None, max_length=256)
    issuer_designation: str | None = Field(default=None, max_length=200)
    accreditation_or_licensing_body: str | None = Field(default=None, max_length=256)
    certificate_or_reference_id: str | None = Field(default=None, max_length=160)
    issue_date: str | None = Field(default=None, max_length=64)
    expiry_date: str | None = Field(default=None, max_length=64)
    program_or_employment_details: str | None = Field(default=None, max_length=400)
    suggested_queries: list[str] = Field(default_factory=list, max_length=5)


DocumentEvidenceSourceType = Literal[
    "official_primary",
    "company_controlled",
    "independent_reputable",
    "user_review_or_complaint",
    "search_snippet",
    "unavailable_source",
    "url_scan",
]

DocumentEvidenceAuthority = Literal[
    "authoritative",
    "official_company",
    "reputable_third_party",
    "community_signal",
    "unverified_snippet",
    "unavailable",
]


class DocumentEvidenceItemDTO(StrictSchema):
    """Single source-linked evidence ledger entry for deep document research."""

    evidence_id: UUID = Field(default_factory=uuid4)
    claim_id: str = Field(min_length=1, max_length=64)
    source_type: DocumentEvidenceSourceType
    source_name: str = Field(min_length=1, max_length=160)
    source_url: str | None = Field(default=None, max_length=2048)
    retrieved_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    publication_date: str | None = Field(default=None, max_length=64)
    extracted_fact: str = Field(min_length=1, max_length=1000)
    matched_claim: str = Field(min_length=1, max_length=320)
    relationship: Literal["supports", "contradicts", "inconclusive"]
    authority_level: DocumentEvidenceAuthority
    confidence: Literal["high", "medium", "low"]
    limitations: list[str] = Field(default_factory=list, max_length=10)
    retrieval_status: Literal[
        "completed",
        "partial",
        "skipped",
        "unavailable",
        "failed",
        "record_not_found",
    ] = "completed"

    @field_validator("retrieved_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class VerificationQuestionResultDTO(StrictSchema):
    """Independent answer to one of the seven core document verification questions."""

    dimension: Literal[
        "organization_exists",
        "organization_legally_registered",
        "website_belongs_to_organization",
        "issuer_authorized",
        "certificate_id_exists",
        "official_portal_confirms_document",
        "document_still_valid",
    ]
    question: str = Field(min_length=1, max_length=200)
    status: Literal["verified", "contradicted", "unresolved", "unavailable", "manual_required"]
    summary: str = Field(min_length=1, max_length=400)
    source_urls: list[str] = Field(default_factory=list, max_length=10)
    limitations: list[str] = Field(default_factory=list, max_length=6)


class ResearchSummaryDTO(StrictSchema):
    """Operational telemetry describing bounded live research execution."""

    provider: str = Field(min_length=1, max_length=64)
    live_research_enabled: bool = False
    live_research_status: Literal[
        "completed",
        "partial",
        "not_configured",
        "failed",
        "rate_limited",
        "timed_out",
    ] = "not_configured"
    queries_executed: int = Field(default=0, ge=0)
    queries_budget: int = Field(default=0, ge=0)
    official_sources_checked: int = Field(default=0, ge=0)
    independent_sources_checked: int = Field(default=0, ge=0)
    cache_hits: int = Field(default=0, ge=0)
    status_reason: str = Field(min_length=1, max_length=320)


class DocumentVerificationDTO(StrictSchema):
    """Complete deep intelligence research & evidence correlation payload for a document scan."""

    verification_status: Literal[
        "VERIFIED",
        "PARTIALLY VERIFIED",
        "SUSPICIOUS",
        "UNABLE TO VERIFY",
    ]
    company_verification: VerificationStatus = VerificationStatus.UNABLE_TO_VERIFY
    issuer_verification: VerificationStatus = VerificationStatus.UNABLE_TO_VERIFY
    certificate_verification: VerificationStatus = VerificationStatus.UNABLE_TO_VERIFY
    extracted_claims: StructuredDocumentClaimsDTO = Field(
        default_factory=StructuredDocumentClaimsDTO
    )
    verification_questions: list[VerificationQuestionResultDTO] = Field(
        default_factory=list, max_length=10
    )
    research_summary: ResearchSummaryDTO
    evidence: list[DocumentEvidenceItemDTO] = Field(default_factory=list, max_length=60)
    verified_claims: list[str] = Field(default_factory=list, max_length=20)
    contradictions: list[str] = Field(default_factory=list, max_length=20)
    unresolved_claims: list[str] = Field(default_factory=list, max_length=20)
    unavailable_checks: list[str] = Field(default_factory=list, max_length=20)
    research_coverage: list[CheckCoverageDTO] = Field(default_factory=list, max_length=30)
    limitations: list[str] = Field(default_factory=list, max_length=30)
    checked_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("checked_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)
