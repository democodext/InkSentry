"""FastAPI dependency wiring for services, adapters, repositories, and Stage 4 integrations."""

from __future__ import annotations

from functools import lru_cache

from fastapi import Request

from app.adapters.ai.base import AIExtractionPort
from app.adapters.ai.gemini_adapter import DEFAULT_GEMINI_MODEL, GeminiStructuredAdapter
from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.ai.openai_adapter import DEFAULT_OPENAI_MODEL, OpenAIStructuredAdapter
from app.adapters.ocr.base import OCRProviderPort
from app.adapters.ocr.null_adapter import NullUnavailableOCRAdapter
from app.adapters.ocr.tesseract_adapter import TesseractOCRAdapter
from app.adapters.ocr.vision_adapter import CloudVisionOCRAdapter
from app.adapters.research.base import ResearchProvider
from app.adapters.research.brave_adapter import BraveSearchResearchAdapter
from app.adapters.research.null_adapter import NullResearchAdapter
from app.adapters.research.tavily_adapter import TavilyResearchAdapter
from app.adapters.threat_intel.base import ThreatIntelPort
from app.adapters.threat_intel.phishtank_adapter import PhishTankAdapter
from app.adapters.threat_intel.threatfox_adapter import ThreatFoxAdapter
from app.adapters.threat_intel.urlhaus_adapter import UrlhausAdapter
from app.adapters.threat_intel.webrisk_adapter import GoogleWebRiskAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings, get_settings
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.integrations.gmail.gmail_client import GmailReadOnlyClient
from app.integrations.gmail.oauth_service import GmailOAuthService
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.security.ssrf_guard import SafeHttpClient
from app.security.token_vault import TokenVault
from app.services.document_analysis import DocumentExtractionService
from app.services.domain_dns import DomainDnsService
from app.services.domain_reputation import DomainReputationService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.research_orchestrator import DocumentResearchOrchestrator
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.repositories import (
    SqliteGmailOAuthRepository,
    SqliteResearchCacheRepository,
    SqliteScanMetadataRepository,
    SqliteThreatCacheRepository,
    SqliteThreatCorrelationRepository,
    SqliteUserAssertionRepository,
)


def build_threat_intel_providers(settings: Settings) -> list[ThreatIntelPort]:
    """Instantiate all threat-intel adapters cleanly with configured credentials."""
    webrisk_key = (
        settings.webrisk_api_key.get_secret_value() if settings.webrisk_api_key else None
    )
    urlhaus_key = (
        settings.urlhaus_auth_key.get_secret_value() if settings.urlhaus_auth_key else None
    )
    threatfox_key = (
        settings.threatfox_auth_key.get_secret_value() if settings.threatfox_auth_key else None
    )
    phishtank_key = (
        settings.phishtank_api_key.get_secret_value() if settings.phishtank_api_key else None
    )
    return [
        GoogleWebRiskAdapter(api_key=webrisk_key),
        UrlhausAdapter(auth_key=urlhaus_key),
        ThreatFoxAdapter(auth_key=threatfox_key),
        PhishTankAdapter(api_key=phishtank_key),
    ]


def build_ai_adapter(settings: Settings) -> AIExtractionPort:
    """Instantiate provider-independent AI adapter with deterministic fallback."""
    ai_key = settings.ai_api_key.get_secret_value() if settings.ai_api_key else None
    model = settings.ai_model.strip() if settings.ai_model else ""
    if settings.ai_provider == "openai":
        return OpenAIStructuredAdapter(
            api_key=ai_key,
            model=model or DEFAULT_OPENAI_MODEL,
        )
    if settings.ai_provider == "gemini":
        return GeminiStructuredAdapter(
            api_key=ai_key,
            model=model or DEFAULT_GEMINI_MODEL,
        )
    return NullDeterministicAIAdapter()


@lru_cache(maxsize=4)
def _cached_ephemeral_vault(env_name: str, explicit_key: str | None) -> TokenVault:
    return TokenVault(
        explicit_key,
        allow_ephemeral=(env_name != "production"),
    )


def build_token_vault(settings: Settings) -> TokenVault:
    """Return TokenVault encrypting OAuth tokens at rest."""
    key = (
        settings.gmail_token_encryption_key.get_secret_value()
        if settings.gmail_token_encryption_key
        else None
    )
    return _cached_ephemeral_vault(settings.env, key)


def build_url_scan_pipeline(settings: Settings) -> SharedUrlScanPipeline:
    """Assemble SharedUrlScanPipeline using configured timeouts, SSRF limits, and SQLite repos."""
    safe_http_for_redirects = SafeHttpClient(
        max_redirects=settings.ssrf_max_redirects,
        connect_timeout_seconds=settings.ssrf_connect_timeout_seconds,
        read_timeout_seconds=settings.ssrf_read_timeout_seconds,
        total_timeout_seconds=settings.ssrf_total_timeout_seconds,
        max_response_bytes=settings.ssrf_max_response_bytes,
    )
    safe_http_for_rdap = SafeHttpClient(
        max_redirects=2,
        connect_timeout_seconds=settings.ssrf_connect_timeout_seconds,
        read_timeout_seconds=settings.rdap_timeout_seconds,
        total_timeout_seconds=settings.rdap_timeout_seconds,
        max_response_bytes=settings.ssrf_max_response_bytes,
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )

    cache_repo = SqliteThreatCacheRepository(settings.sqlite_path)
    metadata_repo = SqliteScanMetadataRepository(settings.sqlite_path)
    correlation_repo = SqliteThreatCorrelationRepository(settings.sqlite_path)

    threat_intel_service = ThreatIntelService(
        providers=build_threat_intel_providers(settings),
        cache_repo=cache_repo,
        timeout_seconds=settings.threat_intel_timeout_seconds,
        positive_ttl_seconds=settings.threat_cache_positive_ttl_seconds,
        negative_ttl_seconds=settings.threat_cache_negative_ttl_seconds,
        circuit_failure_threshold=settings.threat_intel_circuit_failure_threshold,
        circuit_reset_seconds=settings.threat_intel_circuit_reset_seconds,
    )
    domain_dns_service = DomainDnsService(
        safe_http_client=safe_http_for_rdap,
        dns_timeout_seconds=settings.dns_timeout_seconds,
        rdap_enabled=settings.rdap_enabled,
        rdap_timeout_seconds=settings.rdap_timeout_seconds,
    )
    redirect_service = RedirectAnalysisService(safe_http_client=safe_http_for_redirects)
    reputation_service = DomainReputationService(correlation_repo=correlation_repo)

    return SharedUrlScanPipeline(
        normalizer=UrlNormalizationService(),
        threat_intel=threat_intel_service,
        domain_dns=domain_dns_service,
        redirect_analysis=redirect_service,
        reputation_service=reputation_service,
        risk_policy=RiskPolicyEngine(),
        metadata_repo=metadata_repo,
        user_content_hosting_rules=settings.parsed_user_content_hosting_rules,
    )


def build_opportunity_orchestrator(
    settings: Settings,
    *,
    url_pipeline: SharedUrlScanPipeline | None = None,
    ai_adapter: AIExtractionPort | None = None,
) -> OpportunityAnalysisOrchestrator:
    """Assemble Stage 3 OpportunityAnalysisOrchestrator reusing SharedUrlScanPipeline."""
    resolved_url_pipeline = url_pipeline or build_url_scan_pipeline(settings)
    normalizer = UrlNormalizationService()

    safe_http_for_company = SafeHttpClient(
        max_redirects=3,
        connect_timeout_seconds=settings.ssrf_connect_timeout_seconds,
        read_timeout_seconds=settings.ssrf_read_timeout_seconds,
        total_timeout_seconds=settings.ssrf_total_timeout_seconds,
        max_response_bytes=settings.ssrf_max_response_bytes,
    )
    safe_http_for_rdap = SafeHttpClient(
        max_redirects=2,
        connect_timeout_seconds=settings.ssrf_connect_timeout_seconds,
        read_timeout_seconds=settings.rdap_timeout_seconds,
        total_timeout_seconds=settings.rdap_timeout_seconds,
        max_response_bytes=settings.ssrf_max_response_bytes,
        allowed_content_types=frozenset({"application/json", "application/rdap+json"}),
    )
    domain_dns = DomainDnsService(
        safe_http_client=safe_http_for_rdap,
        dns_timeout_seconds=settings.dns_timeout_seconds,
        rdap_enabled=settings.rdap_enabled,
        rdap_timeout_seconds=settings.rdap_timeout_seconds,
    )
    metadata_repo = SqliteScanMetadataRepository(settings.sqlite_path)

    return OpportunityAnalysisOrchestrator(
        classifier=ContextClassifier(),
        extractor=OpportunityExtractionService(),
        signal_engine=OpportunitySignalEngine(),
        company_verifier=CompanyVerificationService(
            normalizer=normalizer,
            domain_dns=domain_dns,
            safe_http_client=safe_http_for_company,
        ),
        recruiter_verifier=RecruiterVerificationService(
            normalizer=normalizer,
            domain_dns=domain_dns,
        ),
        url_pipeline=resolved_url_pipeline,
        risk_policy=RiskPolicyEngine(),
        ai_adapter=ai_adapter if ai_adapter is not None else build_ai_adapter(settings),
        metadata_repo=metadata_repo,
        ai_timeout_seconds=settings.ai_timeout_seconds,
        ai_budget_seconds=settings.ai_budget_seconds,
        ai_semantic_v2=settings.ai_semantic_v2,
    )


def build_email_orchestrator(settings: Settings) -> EmailAnalysisOrchestrator:
    """Assemble Stage 4 EmailAnalysisOrchestrator reusing OpportunityAnalysisOrchestrator."""
    return EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(
            dns_timeout_seconds=settings.dns_timeout_seconds,
        ),
        opportunity_orchestrator=build_opportunity_orchestrator(settings),
        risk_policy=RiskPolicyEngine(),
        metadata_repo=SqliteScanMetadataRepository(settings.sqlite_path),
    )


def build_gmail_oauth_service(settings: Settings) -> GmailOAuthService:
    """Assemble GmailOAuthService with encrypted SQLite token store."""
    client_secret = (
        settings.gmail_client_secret.get_secret_value()
        if settings.gmail_client_secret
        else None
    )
    return GmailOAuthService(
        client_id=settings.gmail_client_id,
        client_secret=client_secret,
        redirect_uri=settings.gmail_redirect_uri,
        token_vault=build_token_vault(settings),
        oauth_repo=SqliteGmailOAuthRepository(settings.sqlite_path),
        timeout_seconds=settings.gmail_oauth_timeout_seconds,
    )


def get_url_scan_pipeline(request: Request) -> SharedUrlScanPipeline:
    """FastAPI dependency returning the URL scan pipeline for the active app settings."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return build_url_scan_pipeline(settings)


def get_opportunity_orchestrator(request: Request) -> OpportunityAnalysisOrchestrator:
    """FastAPI dependency returning the Stage 3 OpportunityAnalysisOrchestrator."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return build_opportunity_orchestrator(settings)


def get_email_orchestrator(request: Request) -> EmailAnalysisOrchestrator:
    """FastAPI dependency returning the Stage 4 EmailAnalysisOrchestrator."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return build_email_orchestrator(settings)


def build_ocr_provider(settings: Settings) -> OCRProviderPort:
    """Instantiate configured OCR provider, failing honestly when disabled/unavailable."""
    if settings.ocr_provider == "tesseract":
        return TesseractOCRAdapter()
    if settings.ocr_provider == "cloud_vision":
        api_key = settings.ocr_api_key.get_secret_value().strip() if settings.ocr_api_key else ""
        return CloudVisionOCRAdapter(api_key=api_key)
    return NullUnavailableOCRAdapter(
        "OCR provider is disabled (INKSENTRY_OCR_PROVIDER=none); image-only text was not extracted."
    )


def get_document_extractor(request: Request) -> DocumentExtractionService:
    """FastAPI dependency returning the universal DocumentExtractionService."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return DocumentExtractionService(
        max_document_bytes=settings.max_document_bytes,
        max_pdf_pages=settings.max_pdf_pages,
        max_image_pixels=settings.max_image_pixels,
        max_image_dimension=settings.max_image_dimension,
        ocr_provider=build_ocr_provider(settings),
        ocr_timeout_seconds=settings.ocr_timeout_seconds,
        ocr_page_limit=settings.ocr_page_limit,
    )


def build_research_provider(settings: Settings) -> ResearchProvider:
    """Instantiate configured live research provider with SSRF-guarded SafeHttpClient."""
    safe_http = SafeHttpClient(
        max_redirects=3,
        connect_timeout_seconds=settings.ssrf_connect_timeout_seconds,
        read_timeout_seconds=settings.research_timeout_seconds,
        total_timeout_seconds=settings.ssrf_total_timeout_seconds,
        max_response_bytes=settings.ssrf_max_response_bytes,
    )
    api_key = settings.research_api_key.get_secret_value().strip() if settings.research_api_key else ""
    if settings.research_provider == "tavily" and api_key:
        return TavilyResearchAdapter(api_key=api_key, safe_http_client=safe_http)
    if settings.research_provider == "brave" and api_key:
        return BraveSearchResearchAdapter(api_key=api_key, safe_http_client=safe_http)
    return NullResearchAdapter(safe_http_client=safe_http)


def get_document_research_orchestrator(request: Request) -> DocumentResearchOrchestrator:
    """FastAPI dependency returning bounded DocumentResearchOrchestrator."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return DocumentResearchOrchestrator(
        research_provider=build_research_provider(settings),
        url_pipeline=build_url_scan_pipeline(settings),
        cache_repo=SqliteResearchCacheRepository(settings.sqlite_path),
        max_queries=settings.research_max_queries,
        max_results_per_query=settings.research_max_results_per_query,
        timeout_seconds=settings.research_timeout_seconds,
        concurrency=settings.research_concurrency,
        cache_ttl_seconds=settings.research_cache_ttl_seconds,
    )


def get_gmail_oauth_service(request: Request) -> GmailOAuthService:
    """FastAPI dependency returning GmailOAuthService."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return build_gmail_oauth_service(settings)


def get_gmail_client(request: Request) -> GmailReadOnlyClient:
    """FastAPI dependency returning GmailReadOnlyClient."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return GmailReadOnlyClient(timeout_seconds=settings.gmail_oauth_timeout_seconds)


def get_user_assertion_repo(request: Request) -> SqliteUserAssertionRepository:
    """FastAPI dependency returning SqliteUserAssertionRepository."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return SqliteUserAssertionRepository(settings.sqlite_path)


def get_scan_metadata_repo(request: Request) -> SqliteScanMetadataRepository:
    """FastAPI dependency returning SqliteScanMetadataRepository."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    return SqliteScanMetadataRepository(settings.sqlite_path)
