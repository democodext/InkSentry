"""abuse.ch URLhaus API v1 adapter (enabled when Auth-Key is configured)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.adapters.threat_intel.base import ThreatIntelVerdict

_URLHAUS_ENDPOINT = "https://urlhaus-api.abuse.ch/v1/url/"


class UrlhausAdapter:
    """Calls abuse.ch URLhaus lookup API when INKSENTRY_URLHAUS_AUTH_KEY is configured."""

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
        return "urlhaus"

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
                reference="URLhaus:unconfigured",
                checked_at=now,
                error_reason="URLhaus Auth-Key is not configured.",
            )

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    _URLHAUS_ENDPOINT,
                    data={"url": normalized_url},
                    headers={"Auth-Key": self._auth_key},
                )
        except httpx.TimeoutException:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:timeout",
                checked_at=now,
                error_reason="URLhaus request timed out.",
            )
        except httpx.HTTPError as exc:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:http_error",
                checked_at=now,
                error_reason=f"URLhaus request failed: {type(exc).__name__}",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:auth_failed",
                checked_at=now,
                error_reason=f"URLhaus authentication failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:rate_limited",
                checked_at=now,
                error_reason="URLhaus rate limit exceeded (HTTP 429).",
            )
        if resp.status_code != 200:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference=f"URLhaus:HTTP_{resp.status_code}",
                checked_at=now,
                error_reason=f"URLhaus returned HTTP {resp.status_code}.",
            )

        try:
            data = resp.json()
        except ValueError:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:invalid_json",
                checked_at=now,
                error_reason="URLhaus returned invalid JSON.",
            )

        if not isinstance(data, dict):
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="URLhaus:malformed_response",
                checked_at=now,
                error_reason="URLhaus returned unexpected non-object JSON.",
            )

        query_status = data.get("query_status")
        if query_status == "ok":
            threat_label = str(data.get("threat") or "malware_download")
            tags = data.get("tags")
            campaign_id = str(tags[0]) if isinstance(tags, list) and tags else None
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="malicious",
                matched_threats=[threat_label],
                indicator_type="url",
                indicator_value=domain or normalized_url,
                match_category=threat_label,
                reference=f"URLhaus:{data.get('id', threat_label)}",
                campaign_id=campaign_id,
                checked_at=now,
                observed_at=now,
                freshness="live",
                confidence="high",
            )

        if query_status == "no_results":
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="clean",
                indicator_type="url",
                indicator_value=domain or normalized_url,
                match_category="no_match",
                reference=f"URLhaus:{query_status}",
                checked_at=now,
                observed_at=now,
                freshness="live",
                confidence="high",
            )

        return ThreatIntelVerdict(
            provider=self.provider_name,
            status="error",
            reference=f"URLhaus:{query_status}" if query_status == "invalid_url" else "URLhaus:unexpected_status",
            checked_at=now,
            error_reason=f"URLhaus returned query_status='{query_status}'.",
        )
