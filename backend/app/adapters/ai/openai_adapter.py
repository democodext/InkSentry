"""OpenAI structured JSON extraction adapter guarded by PIIScrubber and PromptDefenseBoundary."""

from __future__ import annotations

import json

import httpx
from pydantic import ValidationError

from app.adapters.ai.base import AIAnalysisResult
from app.schemas.ai_contracts import AIStructuredOpportunityOutput
from app.security.pii_scrubber import PIIScrubber
from app.security.prompt_defense import PromptDefenseBoundary

_OPENAI_ENDPOINT = "https://api.openai.com/v1/chat/completions"

_TASK_INSTRUCTION = (
    "Extract job/internship opportunity claims, semantic fraud paraphrases, and manipulation cues into JSON with keys: "
    "suggested_category, claimed_company, claimed_company_domain, role_title, work_mode, "
    "stipend_or_salary, recruiter_name, contact_channels, requested_actions, "
    "manipulation_signals, contradiction_notes, semantic_fee_paraphrases, task_scam_cues, "
    "identity_harvest_cues, semantic_intent, evidence_summary. "
    "Recognize paraphrases (e.g. seat reservation charges, onboarding contributions, pay-to-unlock tasks, "
    "withdrawal fees, unnecessary Aadhaar/PAN/passbook demands) and mixed Hindi/English text. "
    "Use null for unknown fields. Never invent verification sources or risk status."
)


class OpenAIStructuredAdapter:
    """Calls OpenAI Chat Completions JSON mode when INKSENTRY_AI_API_KEY is configured."""

    def __init__(
        self,
        api_key: str | None,
        *,
        model: str = "gpt-4o-mini",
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
            )

        payload = {
            "model": self._model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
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
            )
        except httpx.HTTPError as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"OpenAI HTTP error: {type(exc).__name__}",
            )

        if resp.status_code != 200:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"OpenAI returned HTTP {resp.status_code}.",
            )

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
            validated = AIStructuredOpportunityOutput.model_validate(parsed_obj)
        except (KeyError, IndexError, TypeError, ValueError, ValidationError) as exc:
            return AIAnalysisResult(
                used_ai=False,
                provider=self.provider_name,
                injection_signals=envelope.injection_signals,
                error_reason=f"AI output validation failed: {type(exc).__name__}",
            )

        return AIAnalysisResult(
            used_ai=True,
            provider=self.provider_name,
            output=validated,
            injection_signals=envelope.injection_signals,
        )
