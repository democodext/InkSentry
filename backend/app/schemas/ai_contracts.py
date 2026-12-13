"""Strict Pydantic schemas for AI-assisted classification and extraction.

AI outputs are validated with extra='forbid' and are strictly prohibited from
setting final risk statuses, invented sources, or tool invocations.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.schemas.common import ContextCategory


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
