"""OpenAI structured JSON extraction adapter guarded by PIIScrubber and PromptDefenseBoundary."""

from __future__ import annotations

import json

import httpx
from pydantic import ValidationError

from app.adapters.ai.base import AIAnalysisResult
from app.ai.claim_verifier import verify_claims
from app.ai.claim_validation import validate_ai_claims
from app.ai.provider_errors import provider_http_error_reason
from app.ai.semantic_prompt import get_shared_task_instruction, strict_json_schema
from app.schemas.ai_contracts import AI_PROMPT_VERSION, AIStructuredOpportunityOutput
from app.security.pii_scrubber import PIIScrubber
from app.security.prompt_defense import PromptDefenseBoundary

_OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"
DEFAULT_OPENAI_MODEL = "gpt-4o-mini"

_TASK_INSTRUCTION = get_shared_task_instruction()


class OpenAIStructuredAdapter:
    """Calls OpenAI Chat Completions JSON mode when INKSENTRY_AI_API_KEY is configured."""

    def __init__(
        self,
        api_key: str | None,
        *,
        model: str = DEFAULT_OPENAI_MODEL,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else ""
        self._model = model
        self._transport = transport
        self._scrubber = PIIScrubber()
        self._prompt_defense = PromptDefenseBoundary()

    @property
    def provider_name(self) -> str:
        return "openai"

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def analyze_untrusted_text(
        self,
        *,
        text: str,
        title: str | None,
        timeout_seconds: float,
    ) -> AIAnalysisResult:
        combined = f"Title: {title}\n{text}" if title else text
        scrubbed = self._scrubber.scrub(combined)
        envelope = self._prompt_defense.build_extraction_envelope(
            task_instruction=_TASK_INSTRUCTION,
            untrusted_content=scrubbed.scrubbed_text,
            content_label="opportunity",
        )

        if not self.is_configured:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason="OpenAI API key is not configured.",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        payload = {
            "model": self._model,
            "temperature": 0,
            "response_format": {
                "type": "json_schema",
                "json_schema": {
                    "name": "inksentry_ai_extraction",
                    "strict": True,
                    "schema": strict_json_schema(),
                },
            },
            "messages": [
                {"role": "system", "content": envelope.system_instruction},
                {"role": "user", "content": envelope.user_payload},
            ],
        }

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    _OPENAI_ENDPOINT,
                    headers={"Authorization": f"Bearer {self._api_key}"},
                    json=payload,
                )
        except httpx.TimeoutException:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason="OpenAI request timed out.",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )
        except httpx.HTTPError as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"OpenAI HTTP error: {type(exc).__name__}",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        if resp.status_code != 200:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=provider_http_error_reason("OpenAI", resp),
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        dropped_invalid_claims = 0
        try:
            raw_json = resp.json()
            content_str = raw_json["choices"][0]["message"]["content"]
            parsed_obj = json.loads(content_str)
            if not isinstance(parsed_obj, dict):
                raise ValueError("AI output must be a JSON object.")
            # Reject if untrusted prompt injection forced forbidden status/tool keys
            forbidden = {"status", "risk_status", "probability", "scam_score", "tool_calls"} & set(
                parsed_obj.keys()
            )
            if forbidden:
                raise ValueError(f"Forbidden AI output keys: {sorted(forbidden)}")
            raw_claims = parsed_obj.get("claims")
            if isinstance(raw_claims, list):
                parsed_obj["claims"], dropped_invalid_claims = validate_ai_claims(raw_claims)
            validated = AIStructuredOpportunityOutput.model_validate(parsed_obj)
        except (KeyError, IndexError, TypeError, ValueError, ValidationError) as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"AI output validation failed: {type(exc).__name__}",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        verified_claims, dropped_unverified_claims = verify_claims(
            validated.claims,
            scrubbed.scrubbed_text,
        )
        if verified_claims != validated.claims:
            validated = validated.model_copy(update={"claims": verified_claims})

        return AIAnalysisResult(
            used_ai=True,
            provider=self.provider_name,
            output=validated,
            injection_signals=envelope.injection_signals,
            scrubbed_text=scrubbed.scrubbed_text,
            prompt_version=AI_PROMPT_VERSION,
            dropped_claims=dropped_invalid_claims + dropped_unverified_claims,
        )
