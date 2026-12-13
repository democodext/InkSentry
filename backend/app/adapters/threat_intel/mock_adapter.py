"""Test-only mock ThreatIntelPort adapter (never enabled in production)."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone

from app.adapters.threat_intel.base import ThreatIntelVerdict


class MockThreatIntelAdapter:
    """Deterministic test-only provider for unit and integration tests."""

    def __init__(
        self,
        *,
        provider_name: str = "mock_threat_intel",
        malicious_urls: set[str] | None = None,
        malicious_domains: set[str] | None = None,
        simulate_timeout: bool = False,
        simulate_error: str | None = None,
        configured: bool = True,
        campaign_id: str | None = None,
    ) -> None:
        self._provider_name = provider_name
        self._malicious_urls = malicious_urls or set()
        self._malicious_domains = malicious_domains or set()
        self._simulate_timeout = simulate_timeout
        self._simulate_error = simulate_error
        self._configured = configured
        self._campaign_id = campaign_id
        self.call_count = 0

    @property
    def provider_name(self) -> str:
        return self._provider_name

    @property
    def is_configured(self) -> bool:
        return self._configured

    async def lookup_url(
        self,
        normalized_url: str,
        domain: str,
        *,
        timeout_seconds: float,
    ) -> ThreatIntelVerdict:
        self.call_count += 1
        now = datetime.now(timezone.utc)

        if not self._configured:
            return ThreatIntelVerdict(
                provider=self._provider_name,
                status="unconfigured",
                reference=f"{self._provider_name}:unconfigured",
                checked_at=now,
            )

        if self._simulate_timeout:
            await asyncio.sleep(timeout_seconds + 1.0)

        if self._simulate_error:
            return ThreatIntelVerdict(
                provider=self._provider_name,
                status="error",
                reference=f"{self._provider_name}:error",
                checked_at=now,
                error_reason=self._simulate_error,
            )

        if normalized_url in self._malicious_urls or domain in self._malicious_domains:
            ind_type = "domain" if domain in self._malicious_domains and normalized_url not in self._malicious_urls else "url"
            return ThreatIntelVerdict(
                provider=self._provider_name,
                status="malicious",
                matched_threats=["SOCIAL_ENGINEERING"],
                indicator_type=ind_type,  # type: ignore[arg-type]
                indicator_value=domain or normalized_url,
                match_category="SOCIAL_ENGINEERING",
                reference=f"{self._provider_name}:test_match",
                campaign_id=self._campaign_id,
                checked_at=now,
                observed_at=now,
                freshness="live",
                confidence="high",
            )

        return ThreatIntelVerdict(
            provider=self._provider_name,
            status="clean",
            indicator_type="url",
            indicator_value=domain or normalized_url,
            match_category="no_match",
            reference=f"{self._provider_name}:no_match",
            checked_at=now,
            observed_at=now,
            freshness="live",
            confidence="high",
        )
