"""Universal content envelope and ingestion request schemas (Stage 0 contracts)."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.schemas.common import IngestionSource, InputType


class StrictIngestionSchema(BaseModel):
    """Base schema rejecting unknown fields and trimming whitespace."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class ConsentMetadata(StrictIngestionSchema):
    """Explicit user consent metadata attached at ingestion."""

    user_initiated: bool = True
    consent_granted: bool
    consent_scope: Literal["on_demand_scan", "opt_in_monitoring", "gmail_readonly_single"] = (
        "on_demand_scan"
    )
    consented_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

    @field_validator("consent_granted")
    @classmethod
    def _require_explicit_consent(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Explicit user consent (consent_granted=true) is required for scanning.")
        return value

    @field_validator("consented_at")
    @classmethod
    def _ensure_utc(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc)


class SourceProvenance(StrictIngestionSchema):
    """Provenance tracking where the submitted content originated."""

    source: IngestionSource
    platform_hint: str | None = Field(default=None, max_length=64)
    page_url: str | None = Field(default=None, max_length=2048)
    page_title: str | None = Field(default=None, max_length=500)


class ExtractedLinkHint(StrictIngestionSchema):
    """A link + anchor text captured by the browser or document extractor."""

    url: str = Field(min_length=1, max_length=2048)
    anchor_text: str | None = Field(default=None, max_length=300)


class ContentEnvelope(StrictIngestionSchema):
    """Universal ingestion envelope feeding INGEST -> EXTRACT -> CLASSIFY -> VERIFY -> AGGREGATE."""

    envelope_id: UUID = Field(default_factory=uuid4)
    input_type: InputType
    provenance: SourceProvenance
    consent: ConsentMetadata
    ai_consent: bool = False
    primary_url: str | None = Field(default=None, max_length=2048)
    title: str | None = Field(default=None, max_length=500)
    text_content: str | None = Field(default=None, max_length=50_000)
    raw_headers: str | None = Field(default=None, max_length=32_768)
    sender_email: str | None = Field(default=None, max_length=320)
    reply_to_email: str | None = Field(default=None, max_length=320)
    extracted_links: list[ExtractedLinkHint] = Field(default_factory=list, max_length=50)
    metadata: dict[str, str] = Field(default_factory=dict, max_length=20)

    @model_validator(mode="after")
    def _require_inspectable_payload(self) -> ContentEnvelope:
        has_content = any(
            [
                bool(self.primary_url),
                bool(self.text_content),
                bool(self.raw_headers),
                bool(self.extracted_links),
            ]
        )
        if not has_content:
            raise ValueError(
                "ContentEnvelope must include at least one of primary_url, text_content, raw_headers, or extracted_links."
            )
        return self


class UrlAnalyzeRequest(StrictIngestionSchema):
    """Direct URL submission contract for POST /api/v1/analyze/url."""

    url: str = Field(min_length=1, max_length=2048)
    source_context: Literal["whatsapp", "sms", "email", "social_media", "web", "other"] | None = None
    consent_granted: bool = True

    @field_validator("consent_granted")
    @classmethod
    def _require_consent(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Explicit user consent (consent_granted=true) is required.")
        return value

    def to_content_envelope(self) -> ContentEnvelope:
        """Convert direct URL request into canonical ContentEnvelope."""
        return ContentEnvelope(
            input_type=InputType.URL,
            provenance=SourceProvenance(
                source=IngestionSource.MANUAL_PASTE,
                platform_hint=self.source_context,
            ),
            consent=ConsentMetadata(
                user_initiated=True,
                consent_granted=self.consent_granted,
                consent_scope="on_demand_scan",
            ),
            primary_url=self.url,
        )


class EmailAttachmentInput(StrictIngestionSchema):
    """Attachment metadata submitted with an email (never raw executable bytes)."""

    filename: str = Field(min_length=1, max_length=255)
    mime_type: str | None = Field(default=None, max_length=128)
    size_bytes: int | None = Field(default=None, ge=0)


class EmailAnalyzeRequest(StrictIngestionSchema):
    """Manual email submission contract for POST /api/v1/analyze/email."""

    sender_email: str | None = Field(default=None, max_length=320)
    reply_to_email: str | None = Field(default=None, max_length=320)
    subject: str = Field(min_length=1, max_length=500)
    body_text: str = Field(min_length=1, max_length=50_000)
    raw_headers: str | None = Field(default=None, max_length=32_768)
    attachments: list[EmailAttachmentInput] = Field(default_factory=list, max_length=20)
    consent_granted: bool = True
    ai_consent: bool = False

    @field_validator("consent_granted")
    @classmethod
    def _require_consent(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Explicit user consent (consent_granted=true) is required.")
        return value

    def to_content_envelope(self) -> ContentEnvelope:
        """Convert manual email request into canonical ContentEnvelope."""
        return ContentEnvelope(
            input_type=InputType.EMAIL,
            provenance=SourceProvenance(source=IngestionSource.MANUAL_PASTE),
            consent=ConsentMetadata(
                user_initiated=True,
                consent_granted=self.consent_granted,
                consent_scope="on_demand_scan",
            ),
            ai_consent=self.ai_consent,
            title=self.subject,
            text_content=self.body_text,
            raw_headers=self.raw_headers,
            sender_email=self.sender_email,
            reply_to_email=self.reply_to_email,
        )


class GmailAnalyzeRequest(StrictIngestionSchema):
    """Request to analyze a single user-selected Gmail message."""

    message_id: str = Field(min_length=1, max_length=128, pattern=r"^[A-Za-z0-9_-]+$")
    consent_granted: bool = True
    ai_consent: bool = False

    @field_validator("consent_granted")
    @classmethod
    def _require_consent(cls, value: bool) -> bool:
        if not value:
            raise ValueError("Explicit user consent (consent_granted=true) is required.")
        return value
