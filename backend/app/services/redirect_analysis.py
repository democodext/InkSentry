"""Safe redirect chain inspection service backed strictly by SafeHttpClient."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from urllib.parse import urlsplit

from app.core.exceptions import (
    RedirectLimitExceededError,
    RedirectLoopError,
    ResponseSizeExceededError,
    SSRFBlockedError,
    UnsafeUrlError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
)
from app.schemas.common import CheckCoverageStatus, EvidenceStrength, Severity, SourceType
from app.schemas.responses import FindingDTO
from app.security.ssrf_guard import SafeHttpClient
from app.services.url_normalization import NormalizedUrlResult, extract_registrable_domain


@dataclass(frozen=True, slots=True)
class RedirectAnalysisResult:
    """Structured output of RedirectAnalysisService."""

    redirect_chain: list[str] = field(default_factory=list)
    final_url: str | None = None
    final_host: str | None = None
    final_registrable_domain: str | None = None
    status_code: int | None = None
    coverage: CheckCoverageStatus = CheckCoverageStatus.COMPLETED
    findings: list[FindingDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)


class RedirectAnalysisService:
    """Follows HTTP redirects safely via SafeHttpClient and inspects destination changes."""

    def __init__(self, safe_http_client: SafeHttpClient) -> None:
        self._safe_http = safe_http_client

    async def analyze(self, normalized: NormalizedUrlResult) -> RedirectAnalysisResult:
        """Inspect redirect chain without executing scripts or bypassing SSRF controls."""
        now = datetime.now(timezone.utc)
        findings: list[FindingDTO] = []
        limitations: list[str] = []

        if not normalized.is_valid or not normalized.normalized_url:
            return RedirectAnalysisResult(
                coverage=CheckCoverageStatus.SKIPPED,
                limitations=["Redirect inspection skipped because URL failed safety/syntax validation."],
            )

        target_url = normalized.normalized_url
        try:
            fetch_result = await self._safe_http.fetch(target_url, method="GET")
        except SSRFBlockedError as exc:
            findings.append(
                FindingDTO(
                    signal_code="REDIR_SSRF_BLOCKED",
                    title="Redirect or Target Blocked by SSRF Guard",
                    description=str(exc),
                    severity=Severity.HIGH,
                    evidence_strength=EvidenceStrength.STRONG,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference="SafeHttpClient:SSRF",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="ssrf_target",
                )
            )
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.COMPLETED,
                findings=findings,
                limitations=["Redirect inspection aborted because destination targeted a blocked internal IP or host."],
            )
        except RedirectLoopError as exc:
            findings.append(
                FindingDTO(
                    signal_code="REDIR_LOOP_DETECTED",
                    title="HTTP Redirect Loop Detected",
                    description=str(exc),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference="SafeHttpClient:Loop",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="redirect_behavior",
                )
            )
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.PARTIAL,
                findings=findings,
                limitations=[str(exc)],
            )
        except RedirectLimitExceededError as exc:
            findings.append(
                FindingDTO(
                    signal_code="REDIR_LIMIT_EXCEEDED",
                    title="Excessive Redirect Chain",
                    description=str(exc),
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference="SafeHttpClient:MaxHops",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.PARTIAL,
                    correlation_group="redirect_behavior",
                )
            )
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.PARTIAL,
                findings=findings,
                limitations=[str(exc)],
            )
        except UnsupportedContentTypeError as exc:
            findings.append(
                FindingDTO(
                    signal_code="REDIR_UNSUPPORTED_CONTENT_TYPE",
                    title="Non-Web or Downloadable Content-Type Returned",
                    description=(
                        f"{exc} Binary or downloadable payloads are blocked from inspection."
                    ),
                    severity=Severity.LOW,
                    evidence_strength=EvidenceStrength.WEAK,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference="SafeHttpClient:ContentType",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.PARTIAL,
                    correlation_group="response_content",
                )
            )
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.PARTIAL,
                findings=findings,
                limitations=[str(exc)],
            )
        except ResponseSizeExceededError as exc:
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.PARTIAL,
                limitations=[str(exc)],
            )
        except UpstreamTimeoutError as exc:
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.FAILED,
                limitations=[str(exc)],
            )
        except UnsafeUrlError as exc:
            return RedirectAnalysisResult(
                redirect_chain=[target_url],
                coverage=CheckCoverageStatus.FAILED,
                limitations=[f"Redirect trace could not complete: {exc}"],
            )

        final_parsed = urlsplit(fetch_result.final_url)
        final_host = (final_parsed.hostname or "").lower() or None
        final_registrable = extract_registrable_domain(final_host) if final_host else None

        # Detect cross-domain destination changes
        if (
            normalized.registrable_domain
            and final_registrable
            and final_registrable != normalized.registrable_domain
        ):
            findings.append(
                FindingDTO(
                    signal_code="REDIR_CROSS_DOMAIN",
                    title="Cross-Domain Redirect Detected",
                    description=(
                        f"URL redirected from '{normalized.registrable_domain}' to external domain "
                        f"'{final_registrable}' across {max(0, len(fetch_result.redirect_chain) - 1)} hop(s)."
                    ),
                    severity=Severity.MEDIUM if normalized.is_shortener else Severity.LOW,
                    evidence_strength=(
                        EvidenceStrength.MODERATE if normalized.is_shortener else EvidenceStrength.WEAK
                    ),
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference=f"Redirect:{normalized.registrable_domain}->{final_registrable}",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="redirect_destination",
                )
            )

        # Detect HTTPS -> HTTP transport downgrade anywhere in the redirect chain
        schemes = [urlsplit(hop_url).scheme.lower() for hop_url in fetch_result.redirect_chain]
        if "https" in schemes and any(
            schemes[idx] == "http" and "https" in schemes[:idx]
            for idx in range(len(schemes))
        ):
            findings.append(
                FindingDTO(
                    signal_code="REDIR_HTTPS_DOWNGRADE",
                    title="HTTPS-to-HTTP Security Downgrade in Redirect Chain",
                    description="Redirect chain downgraded an encrypted HTTPS link to unencrypted HTTP.",
                    severity=Severity.MEDIUM,
                    evidence_strength=EvidenceStrength.MODERATE,
                    source_type=SourceType.REDIRECT_TRACER,
                    source_reference="SafeHttpClient:SchemeDowngrade",
                    observed_at=now,
                    checked_at=now,
                    method="safe_redirect_trace",
                    coverage=CheckCoverageStatus.COMPLETED,
                    correlation_group="transport_security",
                )
            )

        return RedirectAnalysisResult(
            redirect_chain=fetch_result.redirect_chain,
            final_url=fetch_result.final_url,
            final_host=final_host,
            final_registrable_domain=final_registrable,
            status_code=fetch_result.status_code,
            coverage=CheckCoverageStatus.COMPLETED,
            findings=findings,
            limitations=limitations,
        )
