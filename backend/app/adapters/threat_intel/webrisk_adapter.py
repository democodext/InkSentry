"""Google Web Risk API v1 adapter (commercial-ready when API key is configured)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.adapters.threat_intel.base import ThreatIntelVerdict

_WEBRISK_ENDPOINT = "https://webrisk.googleapis.com/v1/uris:search"
_THREAT_TYPES = ("MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE")


class GoogleWebRiskAdapter:
    """Calls Google Web Risk API when INKSENTRY_WEBRISK_API_KEY is configured."""

    def __init__(
        self,
        api_key: str | None,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else ""
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return "google_web_risk"

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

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
                reference="GoogleWebRisk:unconfigured",
                checked_at=now,
                error_reason="Web Risk API key is not configured.",
            )

        params: list[tuple[str, str]] = [("uri", normalized_url)]
        for threat_type in _THREAT_TYPES:
            params.append(("threatTypes", threat_type))

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                # Send API key in header rather than URL query parameters to avoid URL log exposure.
                resp = await client.get(
                    _WEBRISK_ENDPOINT,
                    params=params,
                    headers={"X-Goog-Api-Key": self._api_key},
                )
        except httpx.TimeoutException:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:timeout",
                checked_at=now,
                error_reason="Google Web Risk request timed out.",
            )
        except httpx.HTTPError as exc:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:http_error",
                checked_at=now,
                error_reason=f"Google Web Risk request failed: {type(exc).__name__}",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:auth_failed",
                checked_at=now,
                error_reason=f"Google Web Risk authentication failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:rate_limited",
                checked_at=now,
                error_reason="Google Web Risk rate limit exceeded (HTTP 429).",
            )
        if resp.status_code != 200:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference=f"GoogleWebRisk:HTTP_{resp.status_code}",
                checked_at=now,
                error_reason=f"Google Web Risk returned HTTP {resp.status_code}.",
            )

        try:
            data = resp.json()
        except ValueError:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:invalid_json",
                checked_at=now,
                error_reason="Google Web Risk returned invalid JSON.",
            )

        if not isinstance(data, dict):
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="GoogleWebRisk:malformed_response",
                checked_at=now,
                error_reason="Google Web Risk returned unexpected non-object JSON.",
            )

        if "threat" in data and data["threat"] is not None:
            threat = data["threat"]
            if not isinstance(threat, dict):
                return ThreatIntelVerdict(
                    provider=self.provider_name,
                    status="error",
                    reference="GoogleWebRisk:malformed_response",
                    checked_at=now,
                    error_reason="Google Web Risk returned malformed 'threat' payload.",
                )
            threat_types = threat.get("threatTypes")
            if not isinstance(threat_types, list) or not threat_types:
                return ThreatIntelVerdict(
                    provider=self.provider_name,
                    status="error",
                    reference="GoogleWebRisk:malformed_response",
                    checked_at=now,
                    error_reason="Google Web Risk returned malformed or empty 'threatTypes'.",
                )
            matched = [str(t) for t in threat_types]
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="malicious",
                matched_threats=matched,
                indicator_type="url",
                indicator_value=domain or normalized_url,
                match_category=matched[0],
                reference=f"GoogleWebRisk:{','.join(matched)}",
                checked_at=now,
                observed_at=now,
                freshness="live",
                confidence="high",
            )

        return ThreatIntelVerdict(
            provider=self.provider_name,
            status="clean",
            indicator_type="url",
            indicator_value=domain or normalized_url,
            match_category="no_match",
            reference="GoogleWebRisk:no_match",
            checked_at=now,
            observed_at=now,
            freshness="live",
            confidence="high",
        )
