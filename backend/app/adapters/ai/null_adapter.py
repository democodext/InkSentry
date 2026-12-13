"""Deterministic no-AI fallback adapter when no AI provider is configured."""

from __future__ import annotations

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.ai_contracts import AI_PROMPT_VERSION
from app.security.prompt_defense import PromptDefenseBoundary


class NullDeterministicAIAdapter:
    """Fallback adapter performing zero external AI calls."""

    def __init__(self) -> None:
        self._prompt_defense = PromptDefenseBoundary()

    @property
    def provider_name(self) -> str:
        return "none"

    @property
    def is_configured(self) -> bool:
        return False

    async def analyze_untrusted_text(
        self,
        *,
        text: str,
        title: str | None,
        timeout_seconds: float,
    ) -> AIAnalysisResult:
        signals = self._prompt_defense.detect_injection_signals(f"{title or ''}\n{text}")
        return AIAnalysisResult(
            used_ai=False,
            provider=self.provider_name,
            output=None,
            injection_signals=signals,
            error_reason="AI provider is not configured; using deterministic extraction.",
            scrubbed_text=f"{title or ''}\n{text}".strip(),
            prompt_version=AI_PROMPT_VERSION,
        )
