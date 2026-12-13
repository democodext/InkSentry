"""abuse.ch ThreatFox IOC API v1 adapter (enabled when Auth-Key is configured)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.adapters.threat_intel.base import ThreatIntelVerdict

_THREATFOX_ENDPOINT = "https://threatfox-api.abuse.ch/api/v1/"


class ThreatFoxAdapter:
    """Queries ThreatFox IOC intelligence for domain/URL malware and phishing campaigns."""

    def __init__(
        self,
        auth_key: str | None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._auth_key = auth_key.strip() if auth_key else ""
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return "threatfox"

    @property
    def is_configured(self) -> bool:
        return bool(self._auth_key)

    async def lookup_url(
        self,
        normalized_url: str,
        domain: str,
        *,
        timeout_seconds: float,
    ) -> ThreatIntelVerdict:
        now = datetime.now(timezone.utc)
        if not self.is_configured:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="unconfigured",
                reference="ThreatFox:unconfigured",
                checked_at=now,
                observed_at=now,
                error_reason="ThreatFox Auth-Key is not configured.",
            )

        search_term = domain.lower().strip(".") or normalized_url
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    _THREATFOX_ENDPOINT,
                    json={"query": "search_ioc", "search_term": search_term},
                    headers={"Auth-Key": self._auth_key},
                )
        except httpx.TimeoutException:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:timeout",
                checked_at=now,
                error_reason="ThreatFox request timed out.",
            )
        except httpx.HTTPError as exc:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:http_error",
                checked_at=now,
                error_reason=f"ThreatFox request failed: {type(exc).__name__}",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:auth_failed",
                checked_at=now,
                error_reason=f"ThreatFox authentication failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:rate_limited",
                checked_at=now,
                error_reason="ThreatFox rate limit exceeded (HTTP 429).",
            )
        if resp.status_code != 200:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference=f"ThreatFox:HTTP_{resp.status_code}",
                checked_at=now,
                error_reason=f"ThreatFox returned HTTP {resp.status_code}.",
            )

        try:
            data = resp.json()
        except ValueError:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:invalid_json",
                checked_at=now,
                error_reason="ThreatFox returned invalid JSON.",
            )

        if not isinstance(data, dict) or "query_status" not in data:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="ThreatFox:malformed_response",
                checked_at=now,
                error_reason="ThreatFox returned malformed payload.",
            )

        q_status = str(data.get("query_status", "")).lower()
        if q_status in {"no_result", "no_results"}:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="clean",
                indicator_type="domain",
                indicator_value=search_term,
                match_category="no_match",
                reference="ThreatFox:no_match",
                checked_at=now,
                observed_at=now,
                freshness="live",
                confidence="high",
            )

        if q_status == "ok":
            items = data.get("data") or []
            if isinstance(items, list) and items:
                first = items[0] if isinstance(items[0], dict) else {}
                threat_type = str(first.get("threat_type") or "ioc_match")
                malware_family = str(first.get("malware_printable") or first.get("malware") or "campaign_ioc")
                ioc_id = str(first.get("id") or "")
                return ThreatIntelVerdict(
                    provider=self.provider_name,
                    status="malicious",
                    matched_threats=[threat_type, malware_family],
                    indicator_type="domain",
                    indicator_value=search_term,
                    match_category=threat_type,
                    reference=f"ThreatFox:{ioc_id or malware_family}",
                    campaign_id=malware_family,
                    checked_at=now,
                    observed_at=now,
                    freshness="live",
                    confidence="high",
                )

        return ThreatIntelVerdict(
            provider=self.provider_name,
            status="error",
            reference=f"ThreatFox:{q_status or 'unknown'}",
            checked_at=now,
            error_reason=f"ThreatFox returned unexpected status '{q_status}'.",
        )
