"""Health and readiness endpoints (GET /api/v1/health, GET /api/v1/ready)."""

from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from app.core.config import Settings, get_settings
from app.schemas.responses import (
    AIExtractionHealthDTO,
    HealthComponentsDTO,
    HealthResponse,
    ThreatIntelHealthDTO,
)
from app.storage.database import check_database_ready

router = APIRouter(tags=["health"])


async def _build_health_payload(request: Request) -> tuple[HealthResponse, bool]:
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    db_ok = await check_database_ready(settings.sqlite_path)

    configured_ti = sum(
        1
        for secret in (settings.webrisk_api_key, settings.urlhaus_auth_key)
        if secret is not None and secret.get_secret_value().strip()
    )

    payload = HealthResponse(
        status="ok" if db_ok else "degraded",
        service=settings.app_name,
        version=settings.app_version,
        timestamp=datetime.now(timezone.utc),
        components=HealthComponentsDTO(
            database="ready" if db_ok else "unavailable",
            threat_intel=ThreatIntelHealthDTO(
                configured_providers=configured_ti,
                mode="enabled" if configured_ti > 0 else "disabled",
            ),
            ai_extraction=AIExtractionHealthDTO(
                provider=settings.ai_provider,
                fallback_mode="deterministic_ready",
            ),
        ),
    )
    return payload, db_ok


@router.get("/health", response_model=HealthResponse)
async def get_health(request: Request) -> HealthResponse:
    """Return service liveness and non-sensitive subsystem readiness."""
    payload, _ = await _build_health_payload(request)
    return payload


@router.get("/ready", response_model=HealthResponse)
async def get_readiness(request: Request) -> JSONResponse:
    """Return HTTP 200 when database and core tables are ready, or 503 if unavailable."""
    payload, db_ok = await _build_health_payload(request)
    return JSONResponse(
        status_code=200 if db_ok else 503,
        content=payload.model_dump(mode="json"),
    )
