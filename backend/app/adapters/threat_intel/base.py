"""Provider-independent Threat Intelligence Port and normalized verdict contract."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Literal, Protocol


@dataclass(frozen=True, slots=True)
class ThreatIntelVerdict:
    """Normalized verdict returned by a ThreatIntelPort provider."""

    provider: str
    status: Literal["malicious", "clean", "error", "unconfigured"]
    matched_threats: list[str] = field(default_factory=list)
    reference: str = ""
    checked_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    error_reason: str | None = None
    from_cache: bool = False
    indicator_type: Literal["url", "domain", "ip", "hash"] = "url"
    indicator_value: str = ""
    match_category: str = ""
    observed_at: datetime | None = None
    freshness: Literal["live", "cached_fresh", "cached_stale", "unverified"] = "live"
    confidence: Literal["high", "medium", "low"] = "high"
    campaign_id: str | None = None


class ThreatIntelPort(Protocol):
    """Protocol implemented by every threat-intelligence provider adapter."""

    @property
    def provider_name(self) -> str:
        """Stable identifier for provenance and cache partitioning."""

    @property
    def is_configured(self) -> bool:
        """Whether valid credentials/configuration are available for live lookups."""

    async def lookup_url(
        self,
        normalized_url: str,
        domain: str,
        *,
        timeout_seconds: float,
    ) -> ThreatIntelVerdict:
        """Query threat-intelligence provider for normalized_url."""
