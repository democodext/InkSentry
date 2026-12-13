"""Privacy-conscious PII and sensitive credential redaction utility.

Used to scrub submitted text before optional AI processing or diagnostic events.
Raw user-submitted email bodies and LinkedIn posts are never logged or persisted.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field


@dataclass(frozen=True, slots=True)
class ScrubResult:
    """Output of PII and secret scrubbing without retaining original values."""

    scrubbed_text: str
    redaction_counts: dict[str, int] = field(default_factory=dict)

    @property
    def total_redactions(self) -> int:
        """Total number of redacted spans."""
        return sum(self.redaction_counts.values())


# Ordered from most specific secret/credential patterns to general PII patterns.
_DEFAULT_PATTERNS: tuple[tuple[str, re.Pattern[str], str], ...] = (
    (
        "jwt",
        re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{6,}\b"),
        "[REDACTED_TOKEN]",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{12,}"),
        "Bearer [REDACTED_TOKEN]",
    ),
    (
        "secret_assignment",
        re.compile(
            r"(?i)\b(password|passcode|pwd|secret|api[_-]?key|access[_-]?token|auth[_-]?token|token|session[_-]?id|cookie)\b"
            r"(\s*[:=]\s*|\s+is\s+)([^\s,;&]{3,})"
        ),
        r"\1\2[REDACTED_SECRET]",
    ),
    (
        "otp",
        re.compile(
            r"(?i)\b(otp|one[- ]time[- ]password|verification\s+code|pin(?:\s+code)?)\b"
            r"(\s*(?:is|:|=|-)\s*|\s+)([A-Za-z0-9]{4,8})\b"
        ),
        r"\1\2[REDACTED_OTP]",
    ),
    (
        "email",
        re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
        "[REDACTED_EMAIL]",
    ),
    (
        "ssn",
        re.compile(r"\b\d{3}-\d{2}-\d{4}\b"),
        "[REDACTED_ID]",
    ),
    (
        "aadhaar",
        re.compile(r"\b\d{4}[\s-]\d{4}[\s-]\d{4}\b"),
        "[REDACTED_ID]",
    ),
    (
        "pan",
        re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"),
        "[REDACTED_ID]",
    ),
    (
        "payment_card",
        re.compile(r"\b(?:\d[ -]*?){13,19}\b"),
        "[REDACTED_CARD]",
    ),
    (
        "phone",
        re.compile(
            r"(?<!\w)(?:\+\d{1,3}[\s.-]?)?(?:\(\d{2,4}\)[\s.-]?|\d{2,5}[\s.-])\d{3,5}[\s.-]?\d{3,5}(?!\w)"
        ),
        "[REDACTED_PHONE]",
    ),
)


class PIIScrubber:
    """Deterministic scrubber removing PII and credential material before AI calls."""

    def __init__(
        self,
        extra_patterns: tuple[tuple[str, re.Pattern[str], str], ...] = (),
    ) -> None:
        self._patterns = _DEFAULT_PATTERNS + extra_patterns

    def scrub(self, text: str) -> ScrubResult:
        """Return redacted text and per-category counts."""
        if not text:
            return ScrubResult(scrubbed_text="", redaction_counts={})

        working = text
        counts: dict[str, int] = {}
        for category, pattern, replacement in self._patterns:
            working, n_subs = pattern.subn(replacement, working)
            if n_subs > 0:
                counts[category] = counts.get(category, 0) + n_subs

        return ScrubResult(scrubbed_text=working, redaction_counts=counts)
