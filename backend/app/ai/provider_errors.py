"""Safe extraction of provider error details for diagnostics."""

from __future__ import annotations

import re

import httpx

_KEY_LIKE_PATTERN = re.compile(
    r"(?i)(?:AIza[0-9A-Za-z_-]{10,}|sk-[0-9A-Za-z_-]{10,}|"
    r"(?:api[_ -]?key|token|secret)\s*(?:[:=]\s*|\s+)[^\s,;]+)"
)
_MAX_ERROR_REASON_LENGTH = 300


def provider_http_error_reason(provider: str, response: httpx.Response) -> str:
    """Include only a provider error's status/message, with credential redaction."""
    reason = f"{provider} returned HTTP {response.status_code}."
    try:
        payload = response.json()
    except (TypeError, ValueError):
        return reason

    if not isinstance(payload, dict):
        return reason
    error = payload.get("error")
    if not isinstance(error, dict):
        return reason

    detail_parts: list[str] = []
    status = error.get("status")
    message = error.get("message")
    if isinstance(status, str) and status.strip():
        detail_parts.append(f"status={status.strip()}")
    if isinstance(message, str) and message.strip():
        detail_parts.append(f"message={message.strip()}")
    if detail_parts:
        detail = "; ".join(detail_parts).replace("\r", " ").replace("\n", " ")
        detail = _KEY_LIKE_PATTERN.sub("[REDACTED_KEY]", detail)
        reason = f"{reason} Provider error: {detail}"

    return reason[:_MAX_ERROR_REASON_LENGTH]
