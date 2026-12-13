"""API v1 router aggregator."""

from fastapi import APIRouter

from app.api.v1.analyze import router as analyze_router
from app.api.v1.gmail import router as gmail_router
from app.api.v1.health import router as health_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health_router)
api_v1_router.include_router(analyze_router)
api_v1_router.include_router(gmail_router)
