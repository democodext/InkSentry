"""Test-only mock AI adapter for deterministic Stage 3 unit and integration tests."""

from __future__ import annotations

from app.adapters.ai.base import AIAnalysisResult
from app.ai.claim_verifier import verify_claims
from app.schemas.ai_contracts import AI_PROMPT_VERSION, AIStructuredOpportunityOutput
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
        scrubbed_text = f"{title or ''}\n{text}".strip()
        if self._error_reason:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=signals,
                error_reason=self._error_reason,
                scrubbed_text=scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        if self._raw_malicious_dict is not None:
            try:
                PromptDefenseBoundary.sanitize_ai_output_dict(self._raw_malicious_dict)
                validated = AIStructuredOpportunityOutput.model_validate(self._raw_malicious_dict)
                verified_claims, dropped_claims = verify_claims(validated.claims, scrubbed_text)
                if verified_claims != validated.claims:
                    validated = validated.model_copy(update={"claims": verified_claims})
                return AIAnalysisResult(
                    used_ai=True,
                    provider=self.provider_name,
                    output=validated,
                    injection_signals=signals,
                    scrubbed_text=scrubbed_text,
                    prompt_version=AI_PROMPT_VERSION,
                    dropped_claims=dropped_claims,
                )
            except Exception as exc:
                return AIAnalysisResult(
                    used_ai=False,
                    provider=self.provider_name,
                    injection_signals=signals,
                    error_reason=f"Blocked unsafe AI response: {exc}",
                    scrubbed_text=scrubbed_text,
                    prompt_version=AI_PROMPT_VERSION,
                )

        verified_claims, dropped_claims = (
            verify_claims(self._output.claims, scrubbed_text)
            if self._output is not None
            else ([], 0)
        )
        verified_output = (
            self._output.model_copy(update={"claims": verified_claims})
            if self._output is not None
            else None
        )
        return AIAnalysisResult(
            used_ai=verified_output is not None,
            provider=self.provider_name,
            output=verified_output,
            injection_signals=signals,
            scrubbed_text=scrubbed_text,
            prompt_version=AI_PROMPT_VERSION,
            dropped_claims=dropped_claims,
        )
