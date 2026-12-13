"""Strict Pydantic schemas for AI-assisted classification and extraction.

AI outputs are validated with extra='forbid' and are strictly prohibited from
setting final risk statuses, invented sources, or tool invocations.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator

from app.schemas.common import ContextCategory


AI_PROMPT_VERSION = "sem-v2.1"
MAX_AI_CLAIMS = 12


class AIClaimType(StrEnum):
    FEE_DEMAND = "FEE_DEMAND"
    TASK_PAYMENT_DEMAND = "TASK_PAYMENT_DEMAND"
    WITHDRAWAL_FEE = "WITHDRAWAL_FEE"
    EQUIPMENT_PURCHASE_DEMAND = "EQUIPMENT_PURCHASE_DEMAND"
    CHEQUE_OVERPAYMENT_REFUND = "CHEQUE_OVERPAYMENT_REFUND"
    IDENTITY_DOC_REQUEST = "IDENTITY_DOC_REQUEST"
    CREDENTIAL_REQUEST = "CREDENTIAL_REQUEST"
    OFF_PLATFORM_CONTACT = "OFF_PLATFORM_CONTACT"
    GUARANTEED_OUTCOME = "GUARANTEED_OUTCOME"
    URGENCY_PRESSURE = "URGENCY_PRESSURE"
    TASK_EARNINGS_PROMISE = "TASK_EARNINGS_PROMISE"
    IMPERSONATION_CLAIM = "IMPERSONATION_CLAIM"


class AIClaim(BaseModel):
    """One evidence candidate emitted by a provider, never a risk verdict."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    claim_type: AIClaimType
    evidence_quote: str = Field(min_length=8, max_length=300)
    money_direction: Literal["from_applicant", "to_applicant", "unclear"] | None = None
    amount_text: str | None = Field(default=None, max_length=40)
    confidence: Literal["low", "medium", "high"]
    language: str | None = Field(default=None, max_length=12)

    @field_validator("claim_type", mode="before")
    @classmethod
    def normalize_claim_type(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().upper()
        return value

    @field_validator("money_direction", mode="before")
    @classmethod
    def normalize_money_direction(cls, value: object) -> object:
        if isinstance(value, str):
            normalized = value.strip().lower()
            return None if normalized in {"none", "n/a", ""} else normalized
        return value

    @field_validator("confidence", mode="before")
    @classmethod
    def normalize_confidence(cls, value: object) -> object:
        if isinstance(value, str):
            return value.strip().lower()
        return value


class AIStructuredOpportunityOutput(BaseModel):
    """Validated JSON schema returned by AIExtractionPort adapters."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    suggested_category: ContextCategory | None = None
    claimed_company: str | None = Field(default=None, max_length=256)
    claimed_company_domain: str | None = Field(default=None, max_length=255)
    role_title: str | None = Field(default=None, max_length=256)
    work_mode: Literal["remote", "hybrid", "onsite"] | None = None
    stipend_or_salary: str | None = Field(default=None, max_length=128)
    recruiter_name: str | None = Field(default=None, max_length=200)
    contact_channels: list[str] = Field(default_factory=list, max_length=10)
    requested_actions: list[str] = Field(default_factory=list, max_length=10)
    manipulation_signals: list[str] = Field(default_factory=list, max_length=10)
    contradiction_notes: list[str] = Field(default_factory=list, max_length=10)
    semantic_fee_paraphrases: list[str] = Field(default_factory=list, max_length=10)
    task_scam_cues: list[str] = Field(default_factory=list, max_length=10)
    identity_harvest_cues: list[str] = Field(default_factory=list, max_length=10)
    semantic_intent: Literal[
        "legitimate_opportunity",
        "recruitment_scam",
        "task_scam",
        "identity_harvesting",
        "phishing",
        "transactional",
        "general",
        "unknown",
    ] | None = None
    evidence_summary: str | None = Field(default=None, max_length=600)
    claims: list[AIClaim] = Field(default_factory=list, max_length=MAX_AI_CLAIMS)
