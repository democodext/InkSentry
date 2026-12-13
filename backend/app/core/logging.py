"""Structured, privacy-preserving application logging."""

from __future__ import annotations

import json
import logging
import math
import re
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

correlation_id_ctx: ContextVar[str] = ContextVar("correlation_id", default="-")

_SENSITIVE_KV_PATTERN = re.compile(
    r"(?i)\b(api[_-]?key|token|secret|password|authorization|cookie|otp)\b\s*[:=]\s*([^\s,;]+)"
)


def sanitize_log_text(message: str, max_length: int = 300) -> str:
    """Redact credential-like patterns and cap log line length."""
    cleaned = _SENSITIVE_KV_PATTERN.sub(r"\1=[REDACTED]", message)
    cleaned = cleaned.replace("\r", " ").replace("\n", " ")
    if len(cleaned) > max_length:
        return f"{cleaned[:max_length]}...[truncated]"
    return cleaned


class PrivacyJsonFormatter(logging.Formatter):
    """Formats log records as JSON without leaking raw user payloads or secrets."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat().replace("+00:00", "Z"),
            "level": record.levelname,
            "logger": record.name,
            "correlation_id": getattr(record, "correlation_id", correlation_id_ctx.get()),
            "message": sanitize_log_text(record.getMessage()),
        }
        event = getattr(record, "event", None)
        if isinstance(event, str):
            payload["event"] = event
        status_code = getattr(record, "status_code", None)
        if isinstance(status_code, int):
            payload["status_code"] = status_code
        method = getattr(record, "method", None)
        if isinstance(method, str):
            payload["method"] = method
        path = getattr(record, "path", None)
        if isinstance(path, str):
            payload["path"] = path
        pipeline_type = getattr(record, "pipeline_type", None)
        if isinstance(pipeline_type, str) and pipeline_type in {
            "email",
            "opportunity",
            "url",
        }:
            payload["pipeline_type"] = pipeline_type
        duration_ms = getattr(record, "duration_ms", None)
        if isinstance(duration_ms, (int, float)) and math.isfinite(duration_ms):
            payload["duration_ms"] = round(duration_ms, 1)
        stage_durations_ms = getattr(record, "stage_durations_ms", None)
        if isinstance(stage_durations_ms, dict):
            safe_durations = {
                stage: round(value, 1)
                for stage, value in stage_durations_ms.items()
                if isinstance(stage, str)
                and re.fullmatch(r"[a-z0-9_.]+", stage)
                and isinstance(value, (int, float))
                and math.isfinite(value)
            }
            if safe_durations:
                payload["stage_durations_ms"] = safe_durations
        if event == "ai_scan_metrics":
            ai_used = getattr(record, "ai_used", None)
            if isinstance(ai_used, bool):
                payload["ai_used"] = ai_used
            for field in ("claims_returned", "claims_verified", "claims_dropped"):
                value = getattr(record, field, None)
                if type(value) is int and value >= 0:
                    payload[field] = value
            latency_ms = getattr(record, "latency_ms", None)
            if isinstance(latency_ms, (int, float)) and math.isfinite(latency_ms) and latency_ms >= 0:
                payload["latency_ms"] = round(latency_ms, 1)
            prompt_version = getattr(record, "prompt_version", None)
            if (
                isinstance(prompt_version, str)
                and re.fullmatch(r"[A-Za-z0-9._-]{0,64}", prompt_version)
            ):
                payload["prompt_version"] = prompt_version
        return json.dumps(payload, ensure_ascii=True)


def configure_logging(level: str = "INFO") -> None:
    """Configure root and application loggers with PrivacyJsonFormatter."""
    root = logging.getLogger()
    root.setLevel(level)

    handler = logging.StreamHandler()
    handler.setFormatter(PrivacyJsonFormatter())

    root.handlers.clear()
    root.addHandler(handler)

    # Avoid verbose third-party transport logs that could echo request URLs
    logging.getLogger("httpx").setLevel(logging.WARNING)
    logging.getLogger("httpcore").setLevel(logging.WARNING)


def get_logger(name: str) -> logging.Logger:
    """Return module logger."""
    return logging.getLogger(name)
