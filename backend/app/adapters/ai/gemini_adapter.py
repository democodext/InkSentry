"""Gemini structured JSON extraction adapter guarded by PIIScrubber and PromptDefenseBoundary."""

from __future__ import annotations

import json

import httpx
from pydantic import ValidationError

from app.adapters.ai.base import AIAnalysisResult
from app.ai.claim_verifier import verify_claims
from app.ai.claim_validation import validate_ai_claims
from app.ai.provider_errors import provider_http_error_reason
from app.ai.semantic_prompt import gemini_response_schema, get_shared_task_instruction
from app.schemas.ai_contracts import AI_PROMPT_VERSION, AIStructuredOpportunityOutput
from app.security.pii_scrubber import PIIScrubber
from app.security.prompt_defense import PromptDefenseBoundary

_TASK_INSTRUCTION = get_shared_task_instruction()
DEFAULT_GEMINI_MODEL = "gemini-3.5-flash-lite"


def build_gemini_generation_config(
    model: str,
    *,
    include_response_schema: bool = True,
    json_mode: bool = True,
) -> dict[str, object]:
    generation_config: dict[str, object] = {"temperature": 0}
    if json_mode:
        generation_config["responseMimeType"] = "application/json"
    if include_response_schema:
        generation_config["responseSchema"] = gemini_response_schema()
    if model.startswith("gemini-2.5"):
        generation_config["thinkingConfig"] = {"thinkingBudget": 0}
    return generation_config


def _validation_error_reason(error: ValidationError) -> str:
    issues = error.errors(
        include_url=False,
        include_context=False,
        include_input=False,
    )
    summaries: list[str] = []
    for issue in issues[:20]:
        location = issue.get("loc", ())
        if not isinstance(location, (tuple, list)):
            location = (location,)
        parts: list[str] = []
        for component in location:
            if isinstance(component, int):
                parts.append(str(component))
            elif isinstance(component, str) and component.isascii() and component.isidentifier():
                parts.append(component)
            else:
                parts.append("<field>")
        path = ".".join(parts) or "<root>"

        error_type = issue.get("type")
        if (
            not isinstance(error_type, str)
            or not error_type.isascii()
            or not error_type.replace("_", "").isalnum()
        ):
            error_type = "validation_error"
        summaries.append(f"{path}: {error_type}")
    if not summaries:
        summaries.append("<root>: validation_error")
    return f"AI output validation failed: {'; '.join(summaries)}"


class GeminiStructuredAdapter:
    """Calls Gemini generateContent JSON mode when INKSENTRY_AI_API_KEY is configured."""

    def __init__(
        self,
        api_key: str | None,
        *,
        model: str = DEFAULT_GEMINI_MODEL,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else ""
        self._model = model
        self._transport = transport
        self._scrubber = PIIScrubber()
        self._prompt_defense = PromptDefenseBoundary()

    @property
    def provider_name(self) -> str:
        return "gemini"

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
                error_reason="Gemini API key is not configured.",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        endpoint = (
            f"https://generativelanguage.googleapis.com/v1beta/models/{self._model}:generateContent"
        )

        def _payload(*, include_response_schema: bool) -> dict[str, object]:
            return {
                "systemInstruction": {"parts": [{"text": envelope.system_instruction}]},
                "contents": [{"role": "user", "parts": [{"text": envelope.user_payload}]}],
                "generationConfig": build_gemini_generation_config(
                    self._model,
                    include_response_schema=include_response_schema,
                ),
            }

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    endpoint,
                    headers={"x-goog-api-key": self._api_key},
                    json=_payload(include_response_schema=True),
                )
                if resp.status_code == 400:
                    resp = await client.post(
                        endpoint,
                        headers={"x-goog-api-key": self._api_key},
                        json=_payload(include_response_schema=False),
                    )
        except httpx.TimeoutException:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason="Gemini request timed out.",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )
        except httpx.HTTPError as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"Gemini HTTP error: {type(exc).__name__}",
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        if resp.status_code != 200:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=provider_http_error_reason("Gemini", resp),
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )

        dropped_invalid_claims = 0
        try:
            raw_json = resp.json()
            text_out = raw_json["candidates"][0]["content"]["parts"][0]["text"]
            parsed_obj = json.loads(text_out)
            if not isinstance(parsed_obj, dict):
                raise ValueError("AI output must be a JSON object.")
            forbidden = {"status", "risk_status", "probability", "scam_score", "tool_calls"} & set(
                parsed_obj.keys()
            )
            if forbidden:
                raise ValueError(f"Forbidden AI output keys: {sorted(forbidden)}")
            raw_claims = parsed_obj.get("claims")
            if isinstance(raw_claims, list):
                parsed_obj["claims"], dropped_invalid_claims = validate_ai_claims(raw_claims)
            validated = AIStructuredOpportunityOutput.model_validate(parsed_obj)
        except ValidationError as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=_validation_error_reason(exc),
                scrubbed_text=scrubbed.scrubbed_text,
                prompt_version=AI_PROMPT_VERSION,
            )
        except (KeyError, IndexError, TypeError, ValueError) as exc:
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
