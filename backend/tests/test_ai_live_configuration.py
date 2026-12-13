"""Tests for provider model configuration and fail-closed AI adapter behavior."""

from __future__ import annotations

import asyncio
import json

import httpx
import pytest

from app.adapters.ai.gemini_adapter import (
    DEFAULT_GEMINI_MODEL,
    GeminiStructuredAdapter,
    build_gemini_generation_config,
)
from app.adapters.ai.openai_adapter import (
    DEFAULT_OPENAI_MODEL,
    OpenAIStructuredAdapter,
)
from app.core.config import Settings
from app.dependencies import build_ai_adapter
from scripts.ai_live_probe import _key_metadata


@pytest.mark.parametrize(
    ("provider", "adapter_type", "default_model"),
    [
        ("gemini", GeminiStructuredAdapter, DEFAULT_GEMINI_MODEL),
        ("openai", OpenAIStructuredAdapter, DEFAULT_OPENAI_MODEL),
    ],
)
def test_ai_adapter_uses_existing_default_model(
    provider: str,
    adapter_type: type[GeminiStructuredAdapter] | type[OpenAIStructuredAdapter],
    default_model: str,
) -> None:
    adapter = build_ai_adapter(
        Settings(_env_file=None, ai_provider=provider, ai_api_key="mock-credential")
    )

    assert isinstance(adapter, adapter_type)
    assert adapter._model == default_model


def test_gemini_default_model_uses_current_flash_model() -> None:
    assert DEFAULT_GEMINI_MODEL == "gemini-3.5-flash-lite"


def test_gemini_thinking_budget_is_disabled_only_for_25_models() -> None:
    config_25 = build_gemini_generation_config("gemini-2.5-flash")
    config_38 = build_gemini_generation_config("gemini-3.8-flash")

    assert config_25["thinkingConfig"] == {"thinkingBudget": 0}
    assert "thinkingConfig" not in config_38


@pytest.mark.parametrize(
    ("provider", "adapter_type"),
    [
        ("gemini", GeminiStructuredAdapter),
        ("openai", OpenAIStructuredAdapter),
    ],
)
def test_ai_model_setting_overrides_provider_default(
    provider: str,
    adapter_type: type[GeminiStructuredAdapter] | type[OpenAIStructuredAdapter],
) -> None:
    adapter = build_ai_adapter(
        Settings(
            _env_file=None,
            ai_provider=provider,
            ai_api_key="mock-credential",
            ai_model="configured-test-model",
        )
    )

    assert isinstance(adapter, adapter_type)
    assert adapter._model == "configured-test-model"


def test_ai_model_setting_reads_inksentry_environment_variable(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("INKSENTRY_AI_PROVIDER", "gemini")
    monkeypatch.setenv("INKSENTRY_AI_MODEL", "environment-test-model")
    monkeypatch.setenv("INKSENTRY_AI_API_KEY", "mock-credential")

    settings = Settings(_env_file=None)
    adapter = build_ai_adapter(settings)

    assert settings.ai_model == "environment-test-model"
    assert isinstance(adapter, GeminiStructuredAdapter)
    assert adapter._model == "environment-test-model"


def test_ai_timeout_environment_override_keeps_existing_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INKSENTRY_AI_TIMEOUT_SECONDS", raising=False)
    assert Settings(_env_file=None).ai_timeout_seconds == 6.0

    monkeypatch.setenv("INKSENTRY_AI_TIMEOUT_SECONDS", "20")
    assert Settings(_env_file=None).ai_timeout_seconds == 20.0


def test_ai_budget_setting_reads_environment_and_defaults_to_four_seconds(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.delenv("INKSENTRY_AI_BUDGET_SECONDS", raising=False)
    assert Settings(_env_file=None).ai_budget_seconds == 4.0

    monkeypatch.setenv("INKSENTRY_AI_BUDGET_SECONDS", "3.5")
    assert Settings(_env_file=None).ai_budget_seconds == 3.5


@pytest.mark.parametrize("budget", [0, 10.01])
def test_ai_budget_setting_rejects_out_of_range_values(budget: float) -> None:
    with pytest.raises(ValueError):
        Settings(_env_file=None, ai_budget_seconds=budget)


@pytest.mark.parametrize(
    ("prefix", "expected_flags"),
    [
        ("AIza", "starts_with_AIza=True starts_with_AQ_dot=False"),
        ("AQ.", "starts_with_AIza=False starts_with_AQ_dot=True"),
    ],
)
def test_live_probe_key_metadata_never_contains_key_suffix(
    prefix: str,
    expected_flags: str,
) -> None:
    key_suffix = "synthetic-secret-suffix"
    api_key = prefix + key_suffix

    metadata = _key_metadata(api_key)

    assert f"key_length={len(api_key)}" in metadata
    assert expected_flags in metadata
    assert key_suffix not in metadata
    assert api_key not in metadata


def _successful_response(provider: str, content: str) -> httpx.Response:
    if provider == "gemini":
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": content}]}}
                ]
            },
        )
    return httpx.Response(
        200,
        json={"choices": [{"message": {"content": content}}]},
    )


@pytest.mark.parametrize("provider", ["gemini", "openai"])
@pytest.mark.parametrize(
    ("failure", "expected_reason"),
    [
        ("http_4xx", "HTTP 401"),
        ("http_5xx", "HTTP 503"),
        ("timeout", "request timed out"),
        ("invalid_json", "JSONDecodeError"),
        ("schema_rejection", "ValidationError"),
    ],
)
def test_provider_failures_return_unavailable_result(
    provider: str,
    failure: str,
    expected_reason: str,
) -> None:
    invalid_schema_content = json.dumps({"unexpected_provider_field": True})

    def _handler(request: httpx.Request) -> httpx.Response:
        if failure == "http_4xx":
            return httpx.Response(401)
        if failure == "http_5xx":
            return httpx.Response(503)
        if failure == "timeout":
            raise httpx.ReadTimeout("synthetic transport timeout", request=request)
        if failure == "invalid_json":
            return httpx.Response(200, content=b"This response is not JSON.")
        return _successful_response(provider, invalid_schema_content)

    if provider == "gemini":
        adapter = GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(_handler),
        )
    else:
        adapter = OpenAIStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(_handler),
        )

    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text="Synthetic input used only by this mocked adapter test.",
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert result.used_ai is False
    assert result.output is None
    actual_reason = (result.error_reason or "").lower()
    if provider == "gemini" and failure == "schema_rejection":
        assert "unexpected_provider_field: extra_forbidden" in actual_reason
    else:
        assert expected_reason.lower() in actual_reason


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_adapters_keep_valid_claim_and_drop_only_invalid_claim(
    provider: str,
    caplog: pytest.LogCaptureFixture,
) -> None:
    submitted_text = "Pay a Rs 1,500 registration fee today."
    valid_claim = {
        "claim_type": "FEE_DEMAND",
        "evidence_quote": submitted_text,
        "money_direction": "from_applicant",
        "amount_text": "Rs 1,500",
        "confidence": "high",
    }
    invalid_claim = {
        "claim_type": "URGENCY_PRESSURE",
        "evidence_quote": "X7Q",
        "confidence": "high",
    }
    response_body = _successful_response(
        provider,
        json.dumps({"claims": [valid_claim, invalid_claim]}),
    )
    if provider == "gemini":
        adapter = GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )
    else:
        adapter = OpenAIStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )

    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text=submitted_text,
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert result.used_ai is True
    assert result.output is not None
    assert len(result.output.claims) == 1
    assert result.output.claims[0].claim_type.value == "FEE_DEMAND"
    assert result.dropped_claims == 1
    assert "ai_claims_dropped count=1 error_types=string_too_short" in caplog.text
    assert "X7Q" not in caplog.text
    assert submitted_text not in caplog.text


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_adapters_succeed_when_all_claims_are_invalid(provider: str) -> None:
    output = {
        "claims": [
            {
                "claim_type": "FEE_DEMAND",
                "evidence_quote": "bad",
                "confidence": "high",
            },
            {
                "claim_type": "UNKNOWN",
                "evidence_quote": "another evidence quote",
                "confidence": "high",
            },
        ]
    }
    response_body = _successful_response(provider, json.dumps(output))
    if provider == "gemini":
        adapter = GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )
    else:
        adapter = OpenAIStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )

    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text="No matching evidence in this input.",
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert result.used_ai is True
    assert result.output is not None
    assert result.output.claims == []
    assert result.dropped_claims == 2


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_adapters_cap_valid_claims_after_filtering(provider: str) -> None:
    repeated_claim = {
        "claim_type": "FEE_DEMAND",
        "evidence_quote": "Pay a registration fee today",
        "money_direction": "from_applicant",
        "amount_text": None,
        "confidence": "medium",
    }
    response_body = _successful_response(
        provider,
        json.dumps(
            {
                "claims": [
                    {"claim_type": "FEE_DEMAND", "evidence_quote": "bad", "confidence": "high"},
                    *[repeated_claim for _ in range(13)],
                ]
            }
        ),
    )
    if provider == "gemini":
        adapter = GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )
    else:
        adapter = OpenAIStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(lambda _request: response_body),
        )

    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text="Pay a registration fee today.",
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert result.used_ai is True
    assert result.output is not None
    assert len(result.output.claims) == 12
    assert result.dropped_claims == 2


def test_gemini_validation_error_reports_only_field_and_error_type() -> None:
    submitted_text = "Synthetic submission text that must not appear in diagnostics."
    invalid_value = "not-a-context-category"

    def _handler(_request: httpx.Request) -> httpx.Response:
        output = {"claims": [], "suggested_category": invalid_value}
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(output)}]}}
                ]
            },
        )

    adapter = GeminiStructuredAdapter(
        "mock-credential",
        transport=httpx.MockTransport(_handler),
    )
    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text=submitted_text,
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert result.used_ai is False
    assert result.error_reason == (
        "AI output validation failed: suggested_category: enum"
    )
    assert invalid_value not in result.error_reason
    assert submitted_text not in result.error_reason


def test_gemini_retries_http_400_without_response_schema() -> None:
    requests: list[dict[str, object]] = []
    input_text = "Pay a Rs 1,500 registration fee today."
    output = {
        "claims": [
            {
                "claim_type": "FEE_DEMAND",
                "evidence_quote": "Pay a Rs 1,500 registration fee",
                "money_direction": "from_applicant",
                "amount_text": "Rs 1,500",
                "confidence": "high",
            }
        ]
    }

    def _handler(request: httpx.Request) -> httpx.Response:
        requests.append(json.loads(request.content))
        if len(requests) == 1:
            return httpx.Response(
                400,
                json={
                    "error": {
                        "status": "INVALID_ARGUMENT",
                        "message": "Slim response schema rejected.",
                    }
                },
            )
        return httpx.Response(
            200,
            json={
                "candidates": [
                    {"content": {"parts": [{"text": json.dumps(output)}]}}
                ]
            },
        )

    adapter = GeminiStructuredAdapter(
        "mock-credential",
        transport=httpx.MockTransport(_handler),
    )
    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text=input_text,
            title=None,
            timeout_seconds=1.0,
        )
    )

    assert len(requests) == 2
    assert "responseSchema" in requests[0]["generationConfig"]
    assert "responseSchema" not in requests[1]["generationConfig"]
    assert requests[1]["generationConfig"]["responseMimeType"] == "application/json"
    assert result.used_ai is True
    assert result.output is not None
    assert len(result.output.claims) == 1
    assert result.output.claims[0].claim_type.value == "FEE_DEMAND"


@pytest.mark.parametrize("provider", ["gemini", "openai"])
def test_http_error_detail_is_limited_and_api_key_redacted(provider: str) -> None:
    fake_key = "AIza" + "FAKE" + "KEY" + "0123456789ABCDEF"
    submitted_text = "Synthetic request text that must not appear in diagnostics."

    def _handler(_request: httpx.Request) -> httpx.Response:
        return httpx.Response(
            400,
            json={
                "error": {
                    "code": 400,
                    "status": "INVALID_ARGUMENT",
                    "message": (
                        f"Unsupported response schema; invalid key {fake_key}. "
                        + ("x" * 400)
                    ),
                },
                "debug": "must-not-be-copied",
                "request_text": submitted_text,
            },
        )

    if provider == "gemini":
        adapter = GeminiStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(_handler),
        )
    else:
        adapter = OpenAIStructuredAdapter(
            "mock-credential",
            transport=httpx.MockTransport(_handler),
        )

    result = asyncio.run(
        adapter.analyze_untrusted_text(
            text=submitted_text,
            title=None,
            timeout_seconds=1.0,
        )
    )
    error_reason = result.error_reason or ""

    assert result.used_ai is False
    assert "HTTP 400" in error_reason
    assert "INVALID_ARGUMENT" in error_reason
    assert "Unsupported response schema" in error_reason
    assert "[REDACTED_KEY]" in error_reason
    assert fake_key not in error_reason
    assert submitted_text not in error_reason
    assert "must-not-be-copied" not in error_reason
    assert len(error_reason) <= 300
