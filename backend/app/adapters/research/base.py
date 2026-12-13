"""Provider-independent ResearchProvider abstraction and shared SafeHttpClient retrieval."""

from __future__ import annotations

from dataclasses import dataclass, field
from html import unescape
import re
from typing import Literal, Protocol

from app.core.exceptions import (
    RedirectLimitExceededError,
    RedirectLoopError,
    ResponseSizeExceededError,
    SSRFBlockedError,
    UnsafeUrlError,
    UnsupportedContentTypeError,
    UpstreamTimeoutError,
)
from app.security.ssrf_guard import SafeHttpClient

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_SCRIPT_STYLE_RE = re.compile(r"<(script|style|noscript)[^>]*>.*?</\1>", re.I | re.S)
_TAG_RE = re.compile(r"<[^>]+>")
_WS_RE = re.compile(r"\s+")
_CAPTCHA_OR_LOGIN_RE = re.compile(
    r"(?:verify you are human|captcha|cf-challenge|access denied|sign in to continue|login required)",
    re.I,
)


@dataclass(frozen=True, slots=True)
class ResearchSearchHit:
    """Single normalized search hit returned by a ResearchProvider."""

    title: str
    url: str
    snippet: str
    published_date: str | None = None
    domain: str | None = None


@dataclass(frozen=True, slots=True)
class ResearchSearchResponse:
    """Bounded search response with explicit error/unconfigured status."""

    provider: str
    status: Literal[
        "completed",
        "not_configured",
        "timed_out",
        "rate_limited",
        "auth_failed",
        "unavailable",
        "error",
    ]
    query: str
    hits: list[ResearchSearchHit] = field(default_factory=list)
    error_reason: str | None = None


@dataclass(frozen=True, slots=True)
class PublicSourceSnapshot:
    """Bounded public source content fetched strictly via SSRF-guarded SafeHttpClient."""

    url: str
    final_url: str | None
    status_code: int | None
    retrieval_status: Literal[
        "completed",
        "manual_required",
        "unavailable",
        "blocked_ssrf",
        "timed_out",
        "failed",
    ]
    title: str | None = None
    text_excerpt: str = ""
    error_reason: str | None = None


class ResearchProvider(Protocol):
    """Protocol implemented by all live public web research adapters."""

    @property
    def provider_name(self) -> str:
        """Stable identifier for provenance and health telemetry."""

    @property
    def is_configured(self) -> bool:
        """Whether backend credentials exist for live search calls."""

    async def health_check(self) -> dict[str, object]:
        """Return non-secret readiness telemetry for health and diagnostics."""

    async def search(
        self,
        query: str,
        *,
        domain_filters: list[str] | None = None,
        max_results: int = 4,
        timeout_seconds: float = 5.0,
    ) -> ResearchSearchResponse:
        """Execute a bounded public web search query."""

    async def retrieve_public_source(
        self,
        url: str,
        *,
        timeout_seconds: float = 5.0,
    ) -> PublicSourceSnapshot:
        """Fetch bounded public source text strictly through SafeHttpClient."""


async def safe_retrieve_public_source(
    url: str,
    *,
    safe_http_client: SafeHttpClient,
    timeout_seconds: float = 5.0,
) -> PublicSourceSnapshot:
    """Safely fetch and normalize bounded public HTML/text without bypassing SSRF or CAPTCHAs."""
    del timeout_seconds  # SafeHttpClient enforces strict connect/read/total bounds internally
    try:
        resp = await safe_http_client.fetch(url, method="GET")
    except (SSRFBlockedError, UnsafeUrlError, RedirectLimitExceededError, RedirectLoopError) as exc:
        return PublicSourceSnapshot(
            url=url,
            final_url=None,
            status_code=None,
            retrieval_status="blocked_ssrf",
            error_reason=exc.message,
        )
    except UpstreamTimeoutError as exc:
        return PublicSourceSnapshot(
            url=url,
            final_url=None,
            status_code=None,
            retrieval_status="timed_out",
            error_reason=exc.message,
        )
    except (UnsupportedContentTypeError, ResponseSizeExceededError) as exc:
        return PublicSourceSnapshot(
            url=url,
            final_url=None,
            status_code=None,
            retrieval_status="unavailable",
            error_reason=exc.message,
        )
    except Exception:
        return PublicSourceSnapshot(
            url=url,
            final_url=None,
            status_code=None,
            retrieval_status="failed",
            error_reason="Failed to retrieve public source over HTTP.",
        )

    final_url = resp.final_url or url
    if resp.status_code in {401, 403, 429}:
        return PublicSourceSnapshot(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            retrieval_status="manual_required",
            error_reason=(
                f"Public source returned HTTP {resp.status_code}; manual verification required "
                "(inkSentry does not bypass authentication or rate limits)."
            ),
        )
    if resp.status_code >= 400:
        return PublicSourceSnapshot(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            retrieval_status="unavailable",
            error_reason=f"Public source returned HTTP {resp.status_code}.",
        )

    decoded = (resp.body_snippet or b"").decode("utf-8", errors="ignore")
    if _CAPTCHA_OR_LOGIN_RE.search(decoded[:8000]):
        return PublicSourceSnapshot(
            url=url,
            final_url=final_url,
            status_code=resp.status_code,
            retrieval_status="manual_required",
            error_reason="Target page presents a CAPTCHA or login gate; manual verification required.",
        )

    title_match = _TITLE_RE.search(decoded)
    title = _WS_RE.sub(" ", unescape(title_match.group(1))).strip()[:200] if title_match else None
    no_script = _SCRIPT_STYLE_RE.sub(" ", decoded)
    plain = _WS_RE.sub(" ", unescape(_TAG_RE.sub(" ", no_script))).strip()
    return PublicSourceSnapshot(
        url=url,
        final_url=final_url,
        status_code=resp.status_code,
        retrieval_status="completed",
        title=title or None,
        text_excerpt=plain[:4000],
    )
