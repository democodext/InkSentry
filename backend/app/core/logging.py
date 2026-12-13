"""Structured, privacy-preserving application logging."""

from __future__ import annotations

import json
import logging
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
