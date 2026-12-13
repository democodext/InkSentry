"""Provider-independent AIExtractionPort protocol and result container."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Protocol

from app.schemas.ai_contracts import AIStructuredOpportunityOutput


@dataclass(frozen=True, slots=True)
class AIAnalysisResult:
    """Result of an optional AI-assisted extraction/classification pass."""

    used_ai: bool
    provider: str
    output: AIStructuredOpportunityOutput | None = None
    injection_signals: list[str] = field(default_factory=list)
    error_reason: str | None = None
    scrubbed_text: str = ""
    prompt_version: str = ""
    dropped_claims: int = 0


class AIExtractionPort(Protocol):
    """Protocol implemented by all AI provider adapters."""

    @property
    def provider_name(self) -> str:
        """Stable identifier for provenance."""

    @property
    def is_configured(self) -> bool:
        """Whether valid credentials are available for AI calls."""

    async def analyze_untrusted_text(
        self,
        *,
        text: str,
        title: str | None,
        timeout_seconds: float,
    ) -> AIAnalysisResult:
        """Extract structured claims from scrubbed, prompt-isolated untrusted text."""
