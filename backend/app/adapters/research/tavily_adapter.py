"""Tavily live web search adapter behind ResearchProvider and SafeHttpClient retrieval."""

from __future__ import annotations

from urllib.parse import urlsplit

import httpx

from app.adapters.research.base import (
    PublicSourceSnapshot,
    ResearchSearchHit,
    ResearchSearchResponse,
    safe_retrieve_public_source,
)
from app.adapters.research.null_adapter import LIVE_RESEARCH_NOT_CONFIGURED
from app.security.ssrf_guard import SafeHttpClient


class TavilyResearchAdapter:
    """Configurable Tavily REST search provider (API key kept strictly server-side)."""

    def __init__(
        self,
        api_key: str | None,
        *,
        safe_http_client: SafeHttpClient | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._api_key = api_key.strip() if api_key else ""
        self._safe_http = safe_http_client or SafeHttpClient()
        self._transport = transport

    @property
    def provider_name(self) -> str:
        return "tavily"

    @property
    def is_configured(self) -> bool:
        return bool(self._api_key)

    async def health_check(self) -> dict[str, object]:
        return {
            "provider": self.provider_name,
            "configured": self.is_configured,
            "status": "ready" if self.is_configured else LIVE_RESEARCH_NOT_CONFIGURED,
        }

    async def search(
        self,
        query: str,
        *,
        domain_filters: list[str] | None = None,
        max_results: int = 4,
        timeout_seconds: float = 5.0,
    ) -> ResearchSearchResponse:
        if not self.is_configured:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="not_configured",
                query=query,
                error_reason=LIVE_RESEARCH_NOT_CONFIGURED,
            )

        payload: dict[str, object] = {
            "query": query[:400],
            "search_depth": "basic",
            "max_results": max(1, min(int(max_results), 8)),
            "include_answer": False,
            "include_raw_content": False,
        }
        if domain_filters:
            payload["include_domains"] = [d.strip().lower() for d in domain_filters[:6] if d.strip()]

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(timeout_seconds),
            ) as client:
                resp = await client.post(
                    "https://api.tavily.com/search",
                    headers={"Authorization": f"Bearer {self._api_key}"},
                    json=payload,
                )
        except httpx.TimeoutException:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="timed_out",
                query=query,
                error_reason=f"Tavily search timed out after {timeout_seconds:.1f}s.",
            )
        except httpx.HTTPError:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="unavailable",
                query=query,
                error_reason="Tavily search network error.",
            )

        if resp.status_code in {401, 403}:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="auth_failed",
                query=query,
                error_reason=f"Tavily authentication failed (HTTP {resp.status_code}).",
            )
        if resp.status_code == 429:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="rate_limited",
                query=query,
                error_reason="Tavily rate limit exceeded (HTTP 429).",
            )
        if resp.status_code >= 400:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="unavailable",
                query=query,
                error_reason=f"Tavily returned HTTP {resp.status_code}.",
            )

        try:
            body = resp.json()
            raw_results = body.get("results") or []
            if not isinstance(raw_results, list):
                raise ValueError("results must be a list")
            hits: list[ResearchSearchHit] = []
            for item in raw_results[: max(1, min(int(max_results), 8))]:
                if not isinstance(item, dict):
                    continue
                url = str(item.get("url") or "").strip()
                if not url.lower().startswith(("http://", "https://")):
                    continue
                dom = (urlsplit(url).hostname or "").lower() or None
                hits.append(
                    ResearchSearchHit(
                        title=str(item.get("title") or dom or url)[:200],
                        url=url[:2048],
                        snippet=str(item.get("content") or "")[:600],
                        published_date=str(item.get("published_date"))[:64]
                        if item.get("published_date")
                        else None,
                        domain=dom,
                    )
                )
        except Exception:
            return ResearchSearchResponse(
                provider=self.provider_name,
                status="error",
                query=query,
                error_reason="Tavily returned a malformed JSON payload.",
            )

        return ResearchSearchResponse(
            provider=self.provider_name,
            status="completed",
            query=query,
            hits=hits,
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
