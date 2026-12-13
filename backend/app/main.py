"""FastAPI application factory for the inkSentry modular monolith."""

from __future__ import annotations

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.error_handlers import register_exception_handlers
from app.api.middleware import (
    CorrelationAndSecurityHeadersMiddleware,
    InMemoryRateLimitMiddleware,
    RequestSizeLimitMiddleware,
    SlidingWindowIpLimiter,
)
from app.api.v1.router import api_v1_router
from app.core.config import Settings, get_settings
from app.core.logging import configure_logging, get_logger
from app.storage.database import checkpoint_database_wal, ensure_database_ready
from app.storage.repositories import SqliteScanMetadataRepository, SqliteThreatCacheRepository

logger = get_logger("inksentry.lifecycle")


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct and configure the FastAPI application instance."""
    resolved_settings = settings or get_settings()
    if resolved_settings.env == "production":
        has_pepper = bool(resolved_settings.parsed_token_hash_pepper)
        has_legacy = resolved_settings.legacy_static_tokens_enabled and bool(
            resolved_settings.parsed_auth_tokens
        )
        if not resolved_settings.auth_enforced or not (has_pepper or has_legacy):
            raise RuntimeError(
                "Production startup aborted: valid INKSENTRY_TOKEN_HASH_PEPPER (or explicit legacy token config) is required."
            )
    configure_logging(resolved_settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await ensure_database_ready(resolved_settings.sqlite_path)
        if resolved_settings.sqlite_path != ":memory:":
            await SqliteThreatCacheRepository(resolved_settings.sqlite_path).purge_expired()
            await SqliteScanMetadataRepository(resolved_settings.sqlite_path).purge_older_than(
                resolved_settings.scan_metadata_retention_days
            )
        logger.info(
            f"inksentry_startup env={resolved_settings.env}",
            extra={"event": "inksentry_startup"},
        )
        try:
            yield
        finally:
            await checkpoint_database_wal(resolved_settings.sqlite_path)
            logger.info("inksentry_shutdown", extra={"event": "inksentry_shutdown"})

    is_prod = resolved_settings.env == "production"
    application = FastAPI(
        title="inkSentry API",
        version=resolved_settings.app_version,
        description="Digital safety platform backend (inkSentry Modular Monolith).",
        lifespan=lifespan,
        docs_url=None if is_prod else "/docs",
        redoc_url=None if is_prod else "/redoc",
        openapi_url=None if is_prod else "/openapi.json",
    )
    application.state.settings = resolved_settings
    application.state.failed_auth_limiter = SlidingWindowIpLimiter(
        limit_per_minute=resolved_settings.failed_auth_limit_per_minute,
        max_tracked_ips=resolved_settings.rate_limit_max_tracked_ips,
    )

    # Middleware wraps outside-in (last added = outermost), so register innermost first:
    # RequestSizeLimit -> InMemoryRateLimit -> CORS -> CorrelationAndSecurityHeaders (outermost)
    application.add_middleware(
        RequestSizeLimitMiddleware,
        max_request_bytes=resolved_settings.max_request_bytes,
        path_limits={"/api/v1/analyze/document": resolved_settings.max_document_bytes},
    )
    application.add_middleware(
        InMemoryRateLimitMiddleware,
        requests_per_minute=resolved_settings.rate_limit_per_minute,
        max_tracked_ips=resolved_settings.rate_limit_max_tracked_ips,
        trusted_proxy_networks=resolved_settings.parsed_trusted_proxy_networks,
    )
    # Restrict CORS to explicitly configured origins (never wildcard with credentials).
    application.add_middleware(
        CORSMiddleware,
        allow_origins=resolved_settings.cors_origin_list,
        allow_credentials=False,
        allow_methods=["GET", "POST", "OPTIONS"],
        allow_headers=["Content-Type", "X-Correlation-ID", "Authorization", "X-InkSentry-Token"],
    )
    application.add_middleware(CorrelationAndSecurityHeadersMiddleware)

    register_exception_handlers(application)
    application.include_router(api_v1_router)

    return application


app = create_app()
