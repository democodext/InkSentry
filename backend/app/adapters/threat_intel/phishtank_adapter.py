"""PhishTank checkurl reputation adapter (enabled when API key is configured)."""

from __future__ import annotations

from datetime import datetime, timezone

import httpx

from app.adapters.threat_intel.base import ThreatIntelVerdict

_PHISHTANK_ENDPOINT = "https://checkurl.phishtank.com/checkurl/"


class PhishTankAdapter:
    """Queries PhishTank verified phishing database when INKSENTRY_PHISHTANK_API_KEY is configured."""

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
        return "phishtank"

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
                reference="PhishTank:unconfigured",
                checked_at=now,
                observed_at=now,
                error_reason="PhishTank API key is not configured.",
            )

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    _PHISHTANK_ENDPOINT,
                    data={
                        "url": normalized_url,
                        "format": "json",
                        "app_key": self._api_key,
                    },
                    headers={"User-Agent": "inksentry/1.0"},
                )
        except httpx.TimeoutException:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:timeout",
                checked_at=now,
                error_reason="PhishTank request timed out.",
            )
        except httpx.HTTPError as exc:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:http_error",
                checked_at=now,
                error_reason=f"PhishTank request failed: {type(exc).__name__}",
            )

        if resp.status_code in {401, 403}:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:auth_failed",
                checked_at=now,
                error_reason=f"PhishTank authentication failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:rate_limited",
                checked_at=now,
                error_reason="PhishTank rate limit exceeded (HTTP 429).",
            )
        if resp.status_code != 200:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference=f"PhishTank:HTTP_{resp.status_code}",
                checked_at=now,
                error_reason=f"PhishTank returned HTTP {resp.status_code}.",
            )

        try:
            data = resp.json()
        except ValueError:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:invalid_json",
                checked_at=now,
                error_reason="PhishTank returned invalid JSON.",
            )

        if not isinstance(data, dict) or not isinstance(data.get("results"), dict):
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="error",
                reference="PhishTank:malformed_response",
                checked_at=now,
                error_reason="PhishTank returned malformed results payload.",
            )

        results = data["results"]
        in_db = bool(results.get("in_database"))
        verified = bool(results.get("verified"))
        valid = bool(results.get("valid", True))
        phish_id = str(results.get("phish_id") or "")

        if in_db and verified and valid:
            return ThreatIntelVerdict(
                provider=self.provider_name,
                status="malicious",
                matched_threats=["VERIFIED_PHISHING"],
                indicator_type="url",
                indicator_value=domain or normalized_url,
                match_category="VERIFIED_PHISHING",
                reference=f"PhishTank:{phish_id or 'verified'}",
                campaign_id=f"phishtank:{phish_id}" if phish_id else None,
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
            reference="PhishTank:no_match",
            checked_at=now,
            observed_at=now,
            freshness="live",
            confidence="high",
        )
