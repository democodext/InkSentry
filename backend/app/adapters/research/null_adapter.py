"""Null fallback ResearchProvider reporting LIVE_RESEARCH_NOT_CONFIGURED honestly."""

from __future__ import annotations

from app.adapters.research.base import (
    PublicSourceSnapshot,
    ResearchSearchResponse,
    safe_retrieve_public_source,
)
from app.security.ssrf_guard import SafeHttpClient

LIVE_RESEARCH_NOT_CONFIGURED = "LIVE_RESEARCH_NOT_CONFIGURED"


class NullResearchAdapter:
    """Explicitly reports unconfigured live web search without fabricating hits."""

    def __init__(self, *, safe_http_client: SafeHttpClient | None = None) -> None:
        self._safe_http = safe_http_client or SafeHttpClient()

    @property
    def provider_name(self) -> str:
        return "none"

    @property
    def is_configured(self) -> bool:
        return False

    async def health_check(self) -> dict[str, object]:
        return {
            "provider": self.provider_name,
            "configured": False,
            "status": LIVE_RESEARCH_NOT_CONFIGURED,
        }

    async def search(
        self,
        query: str,
        *,
        domain_filters: list[str] | None = None,
        max_results: int = 4,
        timeout_seconds: float = 5.0,
    ) -> ResearchSearchResponse:
        del domain_filters, max_results, timeout_seconds
        return ResearchSearchResponse(
            provider=self.provider_name,
            status="not_configured",
            query=query,
            hits=[],
            error_reason=LIVE_RESEARCH_NOT_CONFIGURED,
        )

    async def retrieve_public_source(
        self,
        url: str,
        *,
        timeout_seconds: float = 5.0,
    ) -> PublicSourceSnapshot:
        return await safe_retrieve_public_source(
            url,
            safe_http_client=self._safe_http,
            timeout_seconds=timeout_seconds,
        )
