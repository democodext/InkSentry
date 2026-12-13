"""Bounded, jurisdiction-aware live public research orchestrator for document verification."""

from __future__ import annotations

import asyncio
from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
import json
import re
import time
from typing import Literal
from urllib.parse import urlsplit

from app.adapters.research.base import PublicSourceSnapshot, ResearchProvider, ResearchSearchHit
from app.adapters.research.null_adapter import LIVE_RESEARCH_NOT_CONFIGURED, NullResearchAdapter
from app.orchestrators.url_pipeline import SharedUrlScanPipeline, SingleUrlExecution
from app.schemas.common import CheckCoverageStatus, RiskStatus
from app.schemas.document_research import (
    DocumentEvidenceAuthority,
    DocumentEvidenceItemDTO,
    DocumentEvidenceSourceType,
    ResearchSummaryDTO,
    StructuredDocumentClaimsDTO,
)
from app.schemas.responses import CheckCoverageDTO, FindingDTO
from app.storage.repositories import SqliteResearchCacheRepository

_OFFICIAL_GOV_DOMAINS = (
    "mca.gov.in",
    "aicte-india.org",
    "ugc.gov.in",
    "nsdcindia.org",
    "startupindia.gov.in",
    "gst.gov.in",
)
_REPUTABLE_THIRD_PARTY_DOMAINS = (
    "linkedin.com",
    "crunchbase.com",
    "github.com",
    "wikipedia.org",
    "bloomberg.com",
    "reuters.com",
    "zaubacorp.com",
    "tofler.in",
)
_COMMUNITY_SIGNAL_DOMAINS = (
    "reddit.com",
    "quora.com",
    "trustpilot.com",
    "glassdoor.com",
    "ambitionbox.com",
    "mouthshut.com",
)


def classify_source_authority(
    url: str | None,
    *,
    claimed_domain: str | None = None,
    issuer_domain: str | None = None,
) -> tuple[DocumentEvidenceSourceType, DocumentEvidenceAuthority]:
    """Classify retrieved URL authority without promoting reviews or company sites to primary legal proof."""
    if not url:
        return "search_snippet", "unverified_snippet"
    host = (urlsplit(url).hostname or "").lower()
    if host.startswith("www."):
        host = host[4:]

    if any(host == d or host.endswith(f".{d}") for d in _OFFICIAL_GOV_DOMAINS) or host.endswith(
        (".gov.in", ".gov", ".ac.in", ".edu", ".edu.in", ".nic.in")
    ):
        return "official_primary", "authoritative"

    for own in (claimed_domain, issuer_domain):
        clean_own = (own or "").lower().removeprefix("www.")
        if clean_own and (host == clean_own or host.endswith(f".{clean_own}")):
            return "company_controlled", "official_company"

    if any(host == d or host.endswith(f".{d}") for d in _REPUTABLE_THIRD_PARTY_DOMAINS):
        return "independent_reputable", "reputable_third_party"

    if any(host == d or host.endswith(f".{d}") for d in _COMMUNITY_SIGNAL_DOMAINS):
        return "user_review_or_complaint", "community_signal"

    return "search_snippet", "unverified_snippet"


@dataclass(frozen=True, slots=True)
class ResearchExecutionPackage:
    """Bounded research artifacts handed to DocumentCorrelationEngine."""

    research_summary: ResearchSummaryDTO
    evidence_items: list[DocumentEvidenceItemDTO] = field(default_factory=list)
    url_executions: list[SingleUrlExecution] = field(default_factory=list)
    coverage_entries: list[CheckCoverageDTO] = field(default_factory=list)
    limitations: list[str] = field(default_factory=list)
    url_findings: list[FindingDTO] = field(default_factory=list)
    public_snapshots: dict[str, PublicSourceSnapshot] = field(default_factory=dict)


class DocumentResearchOrchestrator:
    """Runs bounded, deterministic-budget web verification and reuses SharedUrlScanPipeline."""

    def __init__(
        self,
        *,
        research_provider: ResearchProvider | None = None,
        url_pipeline: SharedUrlScanPipeline,
        cache_repo: SqliteResearchCacheRepository | None = None,
        max_queries: int = 4,
        max_results_per_query: int = 4,
        timeout_seconds: float = 5.0,
        concurrency: int = 2,
        cache_ttl_seconds: int = 1800,
        circuit_failure_threshold: int = 3,
        circuit_reset_seconds: float = 60.0,
    ) -> None:
        self._provider: ResearchProvider = research_provider or NullResearchAdapter()
        self._url_pipeline = url_pipeline
        self._cache_repo = cache_repo
        self._max_queries = max(1, min(max_queries, 10))
        self._max_results = max(1, min(max_results_per_query, 8))
        self._timeout_seconds = max(0.5, timeout_seconds)
        self._concurrency = max(1, min(concurrency, 4))
        self._cache_ttl_seconds = max(60, cache_ttl_seconds)
        self._circuit_threshold = max(1, circuit_failure_threshold)
        self._circuit_reset_seconds = max(5.0, circuit_reset_seconds)
        self._consecutive_failures = 0
        self._circuit_open_until = 0.0
        self._memory_cache: dict[str, tuple[float, dict[str, object]]] = {}

    def _build_queries(
        self,
        claims: StructuredDocumentClaimsDTO,
    ) -> list[tuple[str, str, list[str] | None]]:
        """Generate prioritized official-first verification queries within budget."""
        queries: list[tuple[str, str, list[str] | None]] = []
        org = claims.organization
        issuer = claims.issuer
        doc = claims.document

        company_name = org.legal_company_name or org.claimed_company_name
        is_india = (org.country or "").lower() == "india" or bool(
            org.company_registration_number and re.match(r"^[UL]\d{5}[A-Z]{2}", org.company_registration_number)
        )

        # 1. Official corporate registration query (MCA / corporate registry)
        if org.company_registration_number and company_name:
            dom_filters = ["mca.gov.in"] if is_india else None
            queries.append(
                (
                    "organization_registration",
                    f'"{company_name}" "{org.company_registration_number}"',
                    dom_filters,
                )
            )
        elif org.company_registration_number:
            queries.append(
                (
                    "organization_registration",
                    f'"{org.company_registration_number}" corporate registration',
                    ["mca.gov.in"] if is_india else None,
                )
            )
        elif company_name:
            queries.append(
                (
                    "organization_existence",
                    f'"{company_name}" official website'
                    + (" MCA corporate India" if is_india else ""),
                    None,
                )
            )

        # 2. Official company/issuer portal & certificate ID check
        if doc.certificate_or_reference_id:
            target_domain = issuer.issuer_domain or org.company_domain
            if target_domain:
                queries.append(
                    (
                        "certificate_verification",
                        f'"{doc.certificate_or_reference_id}" verify certificate',
                        [target_domain],
                    )
                )
            elif company_name:
                queries.append(
                    (
                        "certificate_verification",
                        f'"{company_name}" "{doc.certificate_or_reference_id}" verify',
                        None,
                    )
                )

        # 3. Accreditation / licensing body verification (India AICTE/UGC/NSDC or named body)
        if issuer.accreditation_or_licensing_body and company_name:
            accred_domains: list[str] | None = None
            accred_low = issuer.accreditation_or_licensing_body.lower()
            if "aicte" in accred_low:
                accred_domains = ["aicte-india.org"]
            elif "ugc" in accred_low:
                accred_domains = ["ugc.gov.in"]
            elif "nsdc" in accred_low:
                accred_domains = ["nsdcindia.org"]
            queries.append(
                (
                    "accreditation_check",
                    f'"{company_name}" "{issuer.accreditation_or_licensing_body}"',
                    accred_domains,
                )
            )

        # 4. Domain & public reputation corroboration
        if company_name and org.company_domain:
            queries.append(
                (
                    "domain_corroboration",
                    f'"{company_name}" "{org.company_domain}"',
                    None,
                )
            )
        elif company_name:
            queries.append(
                (
                    "public_reputation",
                    f'"{company_name}" reviews OR scam OR recruitment',
                    None,
                )
            )

        return queries[: self._max_queries]

    async def _cache_get(self, key_raw: str) -> dict[str, object] | None:
        hashed = hashlib.sha256(key_raw.encode("utf-8")).hexdigest()
        now = time.time()
        mem = self._memory_cache.get(hashed)
        if mem and mem[0] > now:
            return mem[1]
        if self._cache_repo is not None:
            try:
                return await self._cache_repo.get_cached(hashed, now_epoch=int(now))
            except Exception:
                return None
        return None

    async def _cache_set(self, key_raw: str, payload: dict[str, object]) -> None:
        hashed = hashlib.sha256(key_raw.encode("utf-8")).hexdigest()
        now = time.time()
        self._memory_cache[hashed] = (now + self._cache_ttl_seconds, payload)
        if self._cache_repo is not None:
            try:
                await self._cache_repo.set_cached(
                    hashed_key=hashed,
                    provider=self._provider.provider_name,
                    payload=payload,
                    ttl_seconds=self._cache_ttl_seconds,
                    now_epoch=int(now),
                )
            except Exception:
                pass

    async def run_research(
        self,
        claims: StructuredDocumentClaimsDTO,
    ) -> ResearchExecutionPackage:
        """Scan extracted document URLs via SharedUrlScanPipeline and run bounded live research."""
        now = datetime.now(timezone.utc)
        evidence_items: list[DocumentEvidenceItemDTO] = []
        coverage_entries: list[CheckCoverageDTO] = []
        limitations: list[str] = []
        url_findings: list[FindingDTO] = []
        public_snapshots: dict[str, PublicSourceSnapshot] = {}

        # 1. Always reuse SharedUrlScanPipeline for embedded URLs & decoded QR URLs
        candidate_urls = list(
            dict.fromkeys(
                u
                for u in (
                    list(claims.document.embedded_urls)
                    + [
                        q
                        for q in claims.document.qr_code_contents
                        if q.lower().startswith(("http://", "https://"))
                    ]
                )
                if u
            )
        )[:8]

        url_executions: list[SingleUrlExecution] = []
        if candidate_urls:
            url_executions = list(
                await asyncio.gather(
                    *(
                        self._url_pipeline.scan_single_url(
                            url,
                            raise_on_malformed=False,
                            claimed_company=claims.organization.claimed_company_name,
                            claimed_domain=claims.organization.company_domain,
                            context_is_hiring=True,
                        )
                        for url in candidate_urls
                    )
                )
            )
            for exec_res in url_executions:
                url_findings.extend(exec_res.findings)
                coverage_entries.extend(exec_res.check_coverage)
                u_dto = exec_res.url_dto
                rel: Literal["supports", "contradicts", "inconclusive"] = "inconclusive"
                if u_dto.url_status in {RiskStatus.KNOWN_MALICIOUS, RiskStatus.HIGH_RISK_SUSPICIOUS}:
                    rel = "contradicts"
                elif (
                    claims.organization.company_domain
                    and u_dto.final_domain
                    and claims.organization.company_domain.lower() == u_dto.final_domain.lower()
                    and u_dto.dns_resolved
                ):
                    rel = "supports"
                evidence_items.append(
                    DocumentEvidenceItemDTO(
                        claim_id="doc_urls",
                        source_type="url_scan",
                        source_name="SharedUrlScanPipeline",
                        source_url=u_dto.final_url or u_dto.normalized_url or u_dto.raw_url,
                        retrieved_at=now,
                        extracted_fact=(
                            f"URL status: {u_dto.url_status.value}; final domain: "
                            f"{u_dto.final_domain or u_dto.registrable_domain or 'unresolved'}"
                            + (f"; domain age: {u_dto.domain_age_days}d" if u_dto.domain_age_days is not None else "")
                        ),
                        matched_claim=u_dto.raw_url,
                        relationship=rel,
                        authority_level="official_company" if rel == "supports" else "reputable_third_party",
                        confidence="high" if u_dto.finding_codes or u_dto.dns_resolved else "low",
                        limitations=list(exec_res.limitations[:5]),
                        retrieval_status="completed" if u_dto.dns_resolved or u_dto.finding_codes else "unavailable",
                    )
                )
        else:
            coverage_entries.append(
                CheckCoverageDTO(
                    check_name="document_url_scan",
                    category="url_normalization",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="No URLs or QR links were embedded in the document.",
                )
            )

        # 2. Live Web Research (explicitly skipped when unconfigured)
        planned_queries = self._build_queries(claims)
        if not self._provider.is_configured:
            limitations.append(
                f"{LIVE_RESEARCH_NOT_CONFIGURED}: Live web search provider is not configured; "
                "public registry and external corroboration checks were skipped."
            )
            coverage_entries.append(
                CheckCoverageDTO(
                    check_name="live_web_research",
                    category="live_research",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=bool(planned_queries),
                    detail=LIVE_RESEARCH_NOT_CONFIGURED,
                )
            )
            return ResearchExecutionPackage(
                research_summary=ResearchSummaryDTO(
                    provider=self._provider.provider_name,
                    live_research_enabled=False,
                    live_research_status="not_configured",
                    queries_executed=0,
                    queries_budget=len(planned_queries),
                    official_sources_checked=0,
                    independent_sources_checked=0,
                    cache_hits=0,
                    status_reason=LIVE_RESEARCH_NOT_CONFIGURED,
                ),
                evidence_items=evidence_items,
                url_executions=url_executions,
                coverage_entries=coverage_entries,
                limitations=limitations,
                url_findings=url_findings,
                public_snapshots=public_snapshots,
            )

        if not planned_queries:
            coverage_entries.append(
                CheckCoverageDTO(
                    check_name="live_web_research",
                    category="live_research",
                    status=CheckCoverageStatus.SKIPPED,
                    applicable=False,
                    detail="No verifiable organization, domain, or certificate claims extracted.",
                )
            )
            return ResearchExecutionPackage(
                research_summary=ResearchSummaryDTO(
                    provider=self._provider.provider_name,
                    live_research_enabled=True,
                    live_research_status="completed",
                    queries_executed=0,
                    queries_budget=0,
                    status_reason="No structured claims required external web queries.",
                ),
                evidence_items=evidence_items,
                url_executions=url_executions,
                coverage_entries=coverage_entries,
                limitations=limitations,
                url_findings=url_findings,
                public_snapshots=public_snapshots,
            )

        if time.monotonic() < self._circuit_open_until:
            limitations.append("Live research circuit breaker is temporarily open due to upstream failures.")
            coverage_entries.append(
                CheckCoverageDTO(
                    check_name="live_web_research",
                    category="live_research",
                    status=CheckCoverageStatus.UNAVAILABLE,
                    applicable=True,
                    detail="Research circuit breaker open after repeated upstream errors.",
                )
            )
            return ResearchExecutionPackage(
                research_summary=ResearchSummaryDTO(
                    provider=self._provider.provider_name,
                    live_research_enabled=True,
                    live_research_status="failed",
                    queries_executed=0,
                    queries_budget=len(planned_queries),
                    status_reason="Circuit breaker open after repeated search failures.",
                ),
                evidence_items=evidence_items,
                url_executions=url_executions,
                coverage_entries=coverage_entries,
                limitations=limitations,
                url_findings=url_findings,
                public_snapshots=public_snapshots,
            )

        sem = asyncio.Semaphore(self._concurrency)
        cache_hits = 0
        official_checked = 0
        independent_checked = 0
        query_statuses: list[str] = []

        async def _execute_one(
            claim_tag: str,
            query_text: str,
            dom_filters: list[str] | None,
        ) -> tuple[str, str, list[ResearchSearchHit], str | None]:
            nonlocal cache_hits
            cache_key = json.dumps(
                {
                    "provider": self._provider.provider_name,
                    "q": query_text,
                    "domains": dom_filters or [],
                    "max": self._max_results,
                },
                sort_keys=True,
            )
            cached = await self._cache_get(f"research:search:{cache_key}")
            if cached is not None:
                cache_hits += 1
                hits = [ResearchSearchHit(**h) for h in cached.get("hits", []) if isinstance(h, dict)]
                return claim_tag, "completed", hits, None

            async with sem:
                resp = await self._provider.search(
                    query_text,
                    domain_filters=dom_filters,
                    max_results=self._max_results,
                    timeout_seconds=self._timeout_seconds,
                )
            if resp.status == "completed":
                self._consecutive_failures = 0
                await self._cache_set(
                    f"research:search:{cache_key}",
                    {
                        "hits": [
                            {
                                "title": h.title,
                                "url": h.url,
                                "snippet": h.snippet,
                                "published_date": h.published_date,
                                "domain": h.domain,
                            }
                            for h in resp.hits
                        ]
                    },
                )
                return claim_tag, "completed", resp.hits, None

            self._consecutive_failures += 1
            if self._consecutive_failures >= self._circuit_threshold:
                self._circuit_open_until = time.monotonic() + self._circuit_reset_seconds
            return claim_tag, resp.status, [], resp.error_reason

        raw_query_results = await asyncio.gather(
            *(_execute_one(tag, q, filters) for tag, q, filters in planned_queries)
        )

        # Retrieve top priority public sources safely via SafeHttpClient (strictly capped)
        urls_to_fetch: list[tuple[str, ResearchSearchHit]] = []
        seen_urls: set[str] = set()
        for claim_tag, q_status, hits, err in raw_query_results:
            query_statuses.append(q_status)
            if q_status != "completed":
                if err and err not in limitations:
                    limitations.append(err)
                evidence_items.append(
                    DocumentEvidenceItemDTO(
                        claim_id=claim_tag,
                        source_type="unavailable_source",
                        source_name=f"{self._provider.provider_name} Search",
                        retrieved_at=now,
                        extracted_fact=err or f"Search query failed ({q_status}).",
                        matched_claim=claim_tag,
                        relationship="inconclusive",
                        authority_level="unavailable",
                        confidence="low",
                        limitations=[err or f"Search status: {q_status}"],
                        retrieval_status="failed" if q_status not in {"rate_limited", "timed_out"} else "unavailable",
                    )
                )
                continue

            if not hits:
                evidence_items.append(
                    DocumentEvidenceItemDTO(
                        claim_id=claim_tag,
                        source_type="search_snippet",
                        source_name=f"{self._provider.provider_name} Search",
                        retrieved_at=now,
                        extracted_fact="No public search results matched this specific query.",
                        matched_claim=claim_tag,
                        relationship="inconclusive",
                        authority_level="unverified_snippet",
                        confidence="low",
                        limitations=[
                            "Absence of a search match does not by itself prove fraud or non-existence."
                        ],
                        retrieval_status="record_not_found",
                    )
                )
                continue

            for hit in hits:
                src_type, auth_level = classify_source_authority(
                    hit.url,
                    claimed_domain=claims.organization.company_domain,
                    issuer_domain=claims.issuer.issuer_domain,
                )
                if src_type == "official_primary":
                    official_checked += 1
                elif src_type in {"company_controlled", "independent_reputable"}:
                    independent_checked += 1

                if hit.url not in seen_urls and len(urls_to_fetch) < 4 and src_type in {
                    "official_primary",
                    "company_controlled",
                    "independent_reputable",
                }:
                    seen_urls.add(hit.url)
                    urls_to_fetch.append((claim_tag, hit))

                evidence_items.append(
                    DocumentEvidenceItemDTO(
                        claim_id=claim_tag,
                        source_type=src_type,
                        source_name=hit.title[:150] or (hit.domain or "Public web result"),
                        source_url=hit.url,
                        retrieved_at=now,
                        publication_date=hit.published_date,
                        extracted_fact=hit.snippet or hit.title,
                        matched_claim=claim_tag,
                        relationship="inconclusive",  # Refined deterministically in DocumentCorrelationEngine
                        authority_level=auth_level,
                        confidence="medium" if src_type in {"official_primary", "company_controlled"} else "low",
                        limitations=(
                            ["User review/complaint signal only; never treated as definitive proof."]
                            if src_type == "user_review_or_complaint"
                            else []
                        ),
                        retrieval_status="completed",
                    )
                )

        if urls_to_fetch:
            async def _fetch_one(target_url: str) -> tuple[str, PublicSourceSnapshot]:
                async with sem:
                    snap = await self._provider.retrieve_public_source(
                        target_url,
                        timeout_seconds=self._timeout_seconds,
                    )
                return target_url, snap

            fetched = await asyncio.gather(*(_fetch_one(hit.url) for _, hit in urls_to_fetch))
            for target_url, snap in fetched:
                public_snapshots[target_url] = snap
                if snap.retrieval_status in {"manual_required", "blocked_ssrf", "timed_out"} and snap.error_reason:
                    if snap.error_reason not in limitations:
                        limitations.append(snap.error_reason)

        completed_q = sum(1 for s in query_statuses if s == "completed")
        if completed_q == len(planned_queries):
            summary_status: Literal["completed", "partial", "not_configured", "failed", "rate_limited", "timed_out"] = "completed"
            cov_status = CheckCoverageStatus.COMPLETED
            reason = f"Completed {completed_q}/{len(planned_queries)} bounded research queries."
        elif completed_q > 0:
            summary_status = "partial"
            cov_status = CheckCoverageStatus.PARTIAL
            reason = f"Partially completed {completed_q}/{len(planned_queries)} research queries."
        elif "rate_limited" in query_statuses:
            summary_status = "rate_limited"
            cov_status = CheckCoverageStatus.UNAVAILABLE
            reason = "Research provider rate limit reached."
        elif "timed_out" in query_statuses:
            summary_status = "timed_out"
            cov_status = CheckCoverageStatus.FAILED
            reason = "Research queries timed out."
        else:
            summary_status = "failed"
            cov_status = CheckCoverageStatus.FAILED
            reason = "Research provider failed to return results."

        coverage_entries.append(
            CheckCoverageDTO(
                check_name="live_web_research",
                category="live_research",
                status=cov_status,
                applicable=True,
                detail=reason,
            )
        )

        return ResearchExecutionPackage(
            research_summary=ResearchSummaryDTO(
                provider=self._provider.provider_name,
                live_research_enabled=True,
                live_research_status=summary_status,
                queries_executed=completed_q,
                queries_budget=len(planned_queries),
                official_sources_checked=official_checked,
                independent_sources_checked=independent_checked,
                cache_hits=cache_hits,
                status_reason=reason,
            ),
            evidence_items=evidence_items,
            url_executions=url_executions,
            coverage_entries=coverage_entries,
            limitations=limitations,
            url_findings=url_findings,
            public_snapshots=public_snapshots,
        )
