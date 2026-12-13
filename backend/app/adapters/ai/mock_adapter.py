"""Test-only mock AI adapter for deterministic Stage 3 unit and integration tests."""

from __future__ import annotations

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.ai_contracts import AIStructuredOpportunityOutput
from app.security.prompt_defense import PromptDefenseBoundary


class MockAIAdapter:
    """Deterministic test-only AI adapter supporting simulated outputs and failures."""

    def __init__(
        self,
        *,
        output: AIStructuredOpportunityOutput | None = None,
        raw_malicious_dict: dict[str, object] | None = None,
        error_reason: str | None = None,
    ) -> None:
        self._output = output
        self._raw_malicious_dict = raw_malicious_dict
        self._error_reason = error_reason
        self._prompt_defense = PromptDefenseBoundary()

    @property
    def provider_name(self) -> str:
        return "mock_ai"

    @property
    def is_configured(self) -> bool:
        return True

    async def analyze_untrusted_text(
        self,
        *,
        text: str,
        title: str | None,
        timeout_seconds: float,
    ) -> AIAnalysisResult:
        signals = self._prompt_defense.detect_injection_signals(f"{title or ''}\n{text}")
        if self._error_reason:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=signals,
                error_reason=self._error_reason,
            )

        if self._raw_malicious_dict is not None:
            try:
                PromptDefenseBoundary.sanitize_ai_output_dict(self._raw_malicious_dict)
                validated = AIStructuredOpportunityOutput.model_validate(self._raw_malicious_dict)
                return AIAnalysisResult(
                    used_ai=True,
                    provider=self.provider_name,
                    output=validated,
                    injection_signals=signals,
                )
            except Exception as exc:
                return AIAnalysisResult(
                    used_ai=False,
                    provider=self.provider_name,
                    injection_signals=signals,
                    error_reason=f"Blocked unsafe AI response: {exc}",
                )

        return AIAnalysisResult(
            used_ai=self._output is not None,
            provider=self.provider_name,
            output=self._output,
            injection_signals=signals,
        )
