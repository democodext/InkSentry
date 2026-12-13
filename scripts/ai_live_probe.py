"""Manually isolate Gemini model, JSON mode, and response-schema compatibility."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from urllib.parse import quote

import httpx

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "backend"))

from app.adapters.ai.gemini_adapter import DEFAULT_GEMINI_MODEL
from app.ai.provider_errors import provider_http_error_reason
from app.ai.semantic_prompt import gemini_response_schema

_API_ROOT = "https://generativelanguage.googleapis.com/v1beta"
_SAMPLE = "Pay Rs 1,500 registration fee today to confirm your role."
_TIMEOUT_DEFAULT_SECONDS = 20.0


def _error_message(response: httpx.Response) -> str:
    if not response.is_success:
        return provider_http_error_reason("Gemini", response)
    return "none"


def _print_result(label: str, response: httpx.Response | None, error: str) -> None:
    status = str(response.status_code) if response is not None else "no response"
    print(
        f"{label}: HTTP status={status}; "
        f"sanitized_error_message={json.dumps(error, ensure_ascii=True)}"
    )


def _key_metadata(api_key: str) -> str:
    return (
        f"key_length={len(api_key)} "
        f"starts_with_AIza={api_key.startswith('AIza')} "
        f"starts_with_AQ_dot={api_key.startswith('AQ.')}"
    )


def _timeout_seconds() -> float:
    raw_timeout = os.environ.get(
        "INKSENTRY_AI_TIMEOUT_SECONDS",
        str(_TIMEOUT_DEFAULT_SECONDS),
    )
    try:
        timeout = float(raw_timeout)
    except ValueError as exc:
        raise ValueError("INKSENTRY_AI_TIMEOUT_SECONDS must be a positive number.") from exc
    if timeout <= 0:
        raise ValueError("INKSENTRY_AI_TIMEOUT_SECONDS must be a positive number.")
    return timeout


def main() -> int:
    api_key = os.environ.get("INKSENTRY_AI_API_KEY", "").strip()
    if not api_key:
        print(
            "Missing INKSENTRY_AI_API_KEY in the process environment. "
            "Set it in PowerShell; this probe never prints the key.",
            file=sys.stderr,
        )
        return 2
    print(f"API key metadata: {_key_metadata(api_key)}")

    provider = os.environ.get("INKSENTRY_AI_PROVIDER", "gemini").strip().lower()
    if provider != "gemini":
        print("Set INKSENTRY_AI_PROVIDER=gemini to run this probe.", file=sys.stderr)
        return 2

    model = os.environ.get("INKSENTRY_AI_MODEL", "").strip() or DEFAULT_GEMINI_MODEL
    try:
        timeout_seconds = _timeout_seconds()
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2

    headers = {"x-goog-api-key": api_key}
    encoded_model = quote(model, safe="")
    accepted_by: list[str] = []
    with httpx.Client(timeout=httpx.Timeout(timeout_seconds)) as client:
        list_response: httpx.Response | None = None
        list_error = "none"
        try:
            list_response = client.get(
                f"{_API_ROOT}/models",
                headers=headers,
                params={"pageSize": 1000},
            )
            list_error = _error_message(list_response)
        except httpx.TimeoutException:
            list_error = "Gemini ListModels request timed out."
        except httpx.HTTPError as exc:
            list_error = f"Gemini ListModels HTTP error: {type(exc).__name__}."
        _print_result("a) ListModels", list_response, list_error)
        if list_response is not None and list_response.is_success:
            accepted_by.append("GET /v1beta/models (ListModels)")

        if list_response is not None and list_response.is_success:
            try:
                listing = list_response.json()
            except (TypeError, ValueError):
                print("  supported generateContent models: unavailable (invalid JSON)")
            else:
                models = listing.get("models", []) if isinstance(listing, dict) else []
                supported_names: list[str] = []
                if isinstance(models, list):
                    for item in models:
                        if (
                            isinstance(item, dict)
                            and isinstance(item.get("name"), str)
                            and isinstance(item.get("supportedGenerationMethods"), list)
                            and "generateContent" in item["supportedGenerationMethods"]
                        ):
                            supported_names.append(item["name"])
                print("  supported generateContent model names:")
                for name in supported_names:
                    print(f"    {name}")

        base_payload = {
            "contents": [{"parts": [{"text": "Reply with the word OK"}]}],
            "generationConfig": {"temperature": 0},
        }
        json_payload = {
            "contents": [{"parts": [{"text": "Reply with the word OK"}]}],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
            },
        }
        schema_payload = {
            "contents": [
                {
                    "parts": [
                        {
                            "text": (
                                "Extract supported claims from this sample: "
                                f"{_SAMPLE}"
                            )
                        }
                    ]
                }
            ],
            "generationConfig": {
                "temperature": 0,
                "responseMimeType": "application/json",
                "responseSchema": gemini_response_schema(),
            },
        }
        for label, accepted_endpoint, payload in (
            (
                "b) generateContent plain",
                "POST /v1beta/models/{configured-model}:generateContent (plain)",
                base_payload,
            ),
            (
                "c) generateContent JSON MIME only",
                "POST /v1beta/models/{configured-model}:generateContent (JSON MIME)",
                json_payload,
            ),
            (
                "d) generateContent with responseSchema",
                "POST /v1beta/models/{configured-model}:generateContent (responseSchema)",
                schema_payload,
            ),
        ):
            response: httpx.Response | None = None
            error = "none"
            try:
                response = client.post(
                    f"{_API_ROOT}/models/{encoded_model}:generateContent",
                    headers=headers,
                    json=payload,
                )
                error = _error_message(response)
            except httpx.TimeoutException:
                error = "Gemini generateContent request timed out."
            except httpx.HTTPError as exc:
                error = f"Gemini generateContent HTTP error: {type(exc).__name__}."
            _print_result(label, response, error)
            if response is not None and response.is_success:
                accepted_by.append(accepted_endpoint)

    if accepted_by:
        print("Google API key accepted (HTTP 2xx) by:")
        for endpoint in accepted_by:
            print(f"  {endpoint}")
    else:
        print("Google API key acceptance not verified: no endpoint returned HTTP 2xx.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
