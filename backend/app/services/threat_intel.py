"""Threat intelligence orchestration with SHA-256 freshness caching, circuit breaker, and telemetry."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import time

from app.adapters.threat_intel.base import ThreatIntelPort, ThreatIntelVerdict
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO
from app.storage.repositories import ThreatCacheRepositoryPort


@dataclass
class ProviderHealthTelemetry:
    """Mutable per-provider circuit breaker & health telemetry state."""

    provider: str
    consecutive_failures: int = 0
    total_requests: int = 0
    total_failures: int = 0
    cache_hits: int = 0
    circuit_state: str = "closed"  # "closed" | "open" | "half_open"
    opened_until_epoch: float = 0.0
    last_error: str | None = None


@dataclass(frozen=True, slots=True)
class ThreatIntelResult:
    """Aggregated threat-intelligence result across configured providers."""

    verdicts: list[ThreatIntelVerdict] = field(default_factory=list)
    hits: list[str] = field(default_factory=list)
    providers_checked: int = 0
    providers_failed: int = 0
    any_provider_configured: bool = False
    coverage: CheckCoverageStatus = CheckCoverageStatus.UNAVAILABLE
    findings: list[FindingDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    provider_telemetry: dict[str, str] = field(default_factory=dict)


class ThreatIntelService:
    """Queries configured ThreatIntelPort adapters concurrently with freshness TTL cache & circuit breaker.

    Cache & Resilience Policy:
    - Positive (malicious) verdicts use positive_ttl_seconds.
    - Negative (clean) verdicts use negative_ttl_seconds.
    - Entries past 75% of their TTL window are tagged 'cached_stale'.
    - Provider timeouts, HTTP errors, and open-circuit failures are NEVER cached as clean.
    """

    def __init__(
        self,
        *,
        providers: list[ThreatIntelPort],
        cache_repo: ThreatCacheRepositoryPort | None = None,
        timeout_seconds: float = 4.0,
        positive_ttl_seconds: int = 1800,
        negative_ttl_seconds: int = 300,
        circuit_failure_threshold: int = 3,
        circuit_reset_seconds: float = 60.0,
    ) -> None:
        self._providers = providers
        self._cache = cache_repo
        self._timeout_seconds = timeout_seconds
        self._positive_ttl = positive_ttl_seconds
        self._negative_ttl = negative_ttl_seconds
        self._circuit_threshold = max(1, circuit_failure_threshold)
        self._circuit_reset_seconds = max(1.0, circuit_reset_seconds)
        self._telemetry: dict[str, ProviderHealthTelemetry] = {
            p.provider_name: ProviderHealthTelemetry(provider=p.provider_name)
            for p in providers
        }

    def get_health_telemetry(self) -> dict[str, ProviderHealthTelemetry]:
        """Return live per-provider circuit breaker & request telemetry."""
        return dict(self._telemetry)

    async def check_url(self, normalized_url: str, domain: str) -> ThreatIntelResult:
        """Look up normalized_url across configured threat-intel providers."""
        now = datetime.now(timezone.utc)
        configured = [p for p in self._providers if p.is_configured]

        if not configured:
            return ThreatIntelResult(
                any_provider_configured=False,
                coverage=CheckCoverageStatus.UNAVAILABLE,
                limitations=[
                    "No live threat-intelligence provider credentials are configured; "
                    "reputation lookup could not be performed."
                ],
            )

        verdicts = await asyncio.gather(
            *(self._lookup_single_provider(provider, normalized_url, domain) for provider in configured)
        )

        hits: list[str] = []
        findings: list[FindingDTO] = []
        limitations: list[str] = []
        telemetry_summary: dict[str, str] = {}
        checked_count = 0
        failed_count = 0

        malicious_providers: list[str] = []
        clean_providers: list[str] = []

        for verdict in verdicts:
            state = self._telemetry.get(verdict.provider)
            if state is not None:
                telemetry_summary[verdict.provider] = state.circuit_state

            if verdict.status == "malicious":
                checked_count += 1
                malicious_providers.append(verdict.provider)
                threat_desc = ", ".join(verdict.matched_threats) or "malicious_url"
                match_cat = verdict.match_category or (
                    verdict.matched_threats[0] if verdict.matched_threats else "malicious_url"
                )
                hits.append(f"{verdict.provider}:{threat_desc}")
                finding_limits: list[str] = []
                if verdict.freshness == "cached_stale":
                    finding_limits.append(
                        f"Cached indicator from '{verdict.provider}' is nearing TTL expiration ('cached_stale')."
                    )
                findings.append(
                    FindingDTO(
                        signal_code="TI_MALICIOUS_MATCH",
                        title=f"Confirmed Malicious URL ({verdict.provider})",
                        description=(
                            f"Threat intelligence provider '{verdict.provider}' flagged this URL "
                            f"for: {threat_desc}."
                        ),
                        severity=Severity.CRITICAL,
                        evidence_strength=EvidenceStrength.STRONG,
                        source_type=SourceType.THREAT_INTEL,
                        source_reference=verdict.reference or verdict.provider,
                        observed_at=verdict.observed_at or verdict.checked_at,
                        checked_at=now,
                        method="threat_intel_lookup",
                        verification_method=f"threat_feed_{verdict.provider}",
                        confidence=verdict.confidence,
                        limitations=finding_limits,
                        provider=verdict.provider,
                        indicator_type=verdict.indicator_type,
                        indicator_value=(verdict.indicator_value or domain or normalized_url)[:320],
                        match_category=match_cat[:100],
                        freshness=verdict.freshness if verdict.freshness != "unverified" else "unknown",  # type: ignore[arg-type]
                        coverage=CheckCoverageStatus.COMPLETED,
                        correlation_group="threat_intel_reputation",
                    )
                )
            elif verdict.status == "clean":
                checked_count += 1
                clean_providers.append(verdict.provider)
            elif verdict.status == "error":
                failed_count += 1
                limitations.append(
                    f"Threat-intelligence provider '{verdict.provider}' unavailable: "
                    f"{verdict.error_reason or 'lookup failed'}."
                )

        if checked_count == 0 and failed_count > 0:
            coverage = CheckCoverageStatus.FAILED
        elif failed_count > 0:
            coverage = CheckCoverageStatus.PARTIAL
        else:
            coverage = CheckCoverageStatus.COMPLETED

        if malicious_providers and clean_providers:
            limitations.append(
                "Threat-intelligence providers disagreed "
                f"(flagged by {', '.join(malicious_providers)}; no match from {', '.join(clean_providers)}); "
                "preserving malicious match."
            )
        elif checked_count > 0 and not hits:
            limitations.append(
                "Threat-intelligence lookup returned no match; absence of a match never proves a URL is safe."
            )

        if any(v.freshness == "cached_stale" for v in verdicts):
            limitations.append(
                "One or more cached threat-intelligence verdicts were marked stale and will refresh on expiry."
            )

        return ThreatIntelResult(
            verdicts=list(verdicts),
            hits=hits,
            providers_checked=checked_count,
            providers_failed=failed_count,
            any_provider_configured=True,
            coverage=coverage,
            findings=findings,
            limitations=list(dict.fromkeys(limitations)),
            provider_telemetry=telemetry_summary,
        )

    async def _lookup_single_provider(
        self,
        provider: ThreatIntelPort,
        normalized_url: str,
        domain: str,
    ) -> ThreatIntelVerdict:
        state = self._telemetry.setdefault(
            provider.provider_name,
            ProviderHealthTelemetry(provider=provider.provider_name),
        )
        now_epoch = time.time()

        # 1. Freshness-aware SHA-256 cache check
        cache_key = f"ti:{provider.provider_name}:{normalized_url}"
        if self._cache is not None:
            cached = await self._cache.get_valid(cache_key)
            if cached is not None:
                cached_status = cached.verdict.get("status")
                if cached_status in {"malicious", "clean"}:
                    state.cache_hits += 1
                    ttl = self._positive_ttl if cached_status == "malicious" else self._negative_ttl
                    remaining = max(0.0, float(cached.expires_at_epoch) - now_epoch)
                    freshness = "cached_stale" if remaining <= (0.25 * ttl) else "cached_fresh"
                    obs_raw = cached.verdict.get("observed_at")
                    obs_dt = None
                    if isinstance(obs_raw, str):
                        try:
                            obs_dt = datetime.fromisoformat(obs_raw)
                        except ValueError:
                            obs_dt = None
                    return ThreatIntelVerdict(
                        provider=provider.provider_name,
                        status=cached_status,  # type: ignore[arg-type]
                        matched_threats=[str(t) for t in cached.verdict.get("matched_threats", [])],  # type: ignore[union-attr]
                        reference=str(cached.verdict.get("reference", provider.provider_name)),
                        indicator_type=str(cached.verdict.get("indicator_type", "url")),  # type: ignore[arg-type]
                        indicator_value=str(cached.verdict.get("indicator_value", domain or normalized_url)),
                        match_category=str(cached.verdict.get("match_category", "")),
                        campaign_id=str(cached.verdict["campaign_id"]) if cached.verdict.get("campaign_id") else None,
                        observed_at=obs_dt,
                        checked_at=datetime.now(timezone.utc),
                        from_cache=True,
                        freshness=freshness,  # type: ignore[arg-type]
                        confidence=str(cached.verdict.get("confidence", "high")),  # type: ignore[arg-type]
                    )

        # 2. Circuit breaker guard (never report open circuit as clean!)
        if state.circuit_state == "open":
            if now_epoch < state.opened_until_epoch:
                state.total_requests += 1
                state.total_failures += 1
                return ThreatIntelVerdict(
                    provider=provider.provider_name,
                    status="error",
                    reference=f"{provider.provider_name}:circuit_open",
                    error_reason="Provider circuit breaker is open after repeated failures.",
                    freshness="unverified",
                )
            state.circuit_state = "half_open"

        state.total_requests += 1
        try:
            verdict = await asyncio.wait_for(
                provider.lookup_url(
                    normalized_url,
                    domain,
                    timeout_seconds=self._timeout_seconds,
                ),
                timeout=self._timeout_seconds,
            )
        except asyncio.TimeoutError:
            verdict = ThreatIntelVerdict(
                provider=provider.provider_name,
                status="error",
                reference=f"{provider.provider_name}:timeout",
                error_reason="Threat-intelligence lookup timed out.",
                freshness="unverified",
            )
        except Exception as exc:  # Defensive boundary so one provider crash never breaks pipeline
            verdict = ThreatIntelVerdict(
                provider=provider.provider_name,
                status="error",
                reference=f"{provider.provider_name}:error",
                error_reason=f"Provider error: {type(exc).__name__}",
                freshness="unverified",
            )

        # 3. Update circuit state and persist ONLY verified clean/malicious results
        if verdict.status in {"malicious", "clean"}:
            state.consecutive_failures = 0
            state.circuit_state = "closed"
            state.opened_until_epoch = 0.0
            state.last_error = None
            if self._cache is not None:
                ttl = self._positive_ttl if verdict.status == "malicious" else self._negative_ttl
                obs_iso = (verdict.observed_at or verdict.checked_at).isoformat()
                await self._cache.set_entry(
                    cache_key,
                    provider.provider_name,
                    {
                        "status": verdict.status,
                        "matched_threats": verdict.matched_threats,
                        "reference": verdict.reference,
                        "indicator_type": verdict.indicator_type,
                        "indicator_value": verdict.indicator_value,
                        "match_category": verdict.match_category,
                        "campaign_id": verdict.campaign_id,
                        "observed_at": obs_iso,
                        "confidence": verdict.confidence,
                    },
                    ttl_seconds=ttl,
                )
        elif verdict.status == "error":
            state.consecutive_failures += 1
            state.total_failures += 1
            state.last_error = verdict.error_reason
            if state.consecutive_failures >= self._circuit_threshold:
                state.circuit_state = "open"
                state.opened_until_epoch = now_epoch + self._circuit_reset_seconds

        return verdict
