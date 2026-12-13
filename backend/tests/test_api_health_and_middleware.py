"""Integration tests for FastAPI app, /api/v1/health, middleware, and error handling."""

from __future__ import annotations

import logging
from pathlib import Path

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.core.logging import PrivacyJsonFormatter
from app.main import create_app


def _make_test_client(
    tmp_path: Path,
    *,
    max_request_bytes: int = 131_072,
    rate_limit_per_minute: int = 30,
) -> TestClient:
    db_file = tmp_path / "test_meta.db"
    settings = Settings(
        env="test",
        sqlite_path=str(db_file),
        max_request_bytes=max_request_bytes,
        rate_limit_per_minute=rate_limit_per_minute,
        cors_origins="http://localhost:5173",
    )
    app = create_app(settings)
    return TestClient(app, raise_server_exceptions=False)


def test_health_endpoint_returns_ok_and_security_headers(tmp_path: Path) -> None:
    with _make_test_client(tmp_path) as client:
        resp = client.get("/api/v1/health")

    assert resp.status_code == 200
    body = resp.json()
    assert body["status"] == "ok"
    assert body["service"] == "inksentry-api"
    assert body["components"]["database"] == "ready"
    assert body["components"]["ai_extraction"]["fallback_mode"] == "deterministic_ready"
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["cache-control"] == "no-store"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["x-correlation-id"].startswith("req-")


def test_unknown_endpoint_returns_standardized_error_envelope(tmp_path: Path) -> None:
    with _make_test_client(tmp_path) as client:
        resp = client.get("/api/v1/does-not-exist", headers={"X-Correlation-ID": "req-custom-99"})

    assert resp.status_code == 404
    body = resp.json()
    assert body["error"]["code"] == "HTTP_404"
    assert body["error"]["correlation_id"] == "req-custom-99"


def test_request_size_limit_rejects_oversized_payload(tmp_path: Path) -> None:
    with _make_test_client(tmp_path, max_request_bytes=1024) as client:
        oversized_payload = {"data": "A" * 2048}
        resp = client.post("/api/v1/health", json=oversized_payload)

    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"


def test_rate_limiter_returns_429_with_retry_after(tmp_path: Path) -> None:
    with _make_test_client(tmp_path, rate_limit_per_minute=2) as client:
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/health").status_code == 200
        blocked = client.get("/api/v1/health")

    assert blocked.status_code == 429
    assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
    assert "retry-after" in blocked.headers


def test_unhandled_exception_does_not_leak_stack_trace(tmp_path: Path) -> None:
    db_file = tmp_path / "err_meta.db"
    app = create_app(Settings(env="test", sqlite_path=str(db_file)))

    @app.get("/api/v1/_test_boom")
    async def _boom() -> None:
        raise RuntimeError("SECRET_DB_PASSWORD=topsecret")

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/api/v1/_test_boom")

    assert resp.status_code == 500
    body = resp.json()
    assert body["error"]["code"] == "INTERNAL_ERROR"
    assert "topsecret" not in resp.text
    assert "RuntimeError" not in resp.text


def test_privacy_json_log_formatter_redacts_secrets() -> None:
    formatter = PrivacyJsonFormatter()
    record = logging.LogRecord(
        name="inksentry.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Attempted call with api_key=sk-secret-12345\nnextline",
        args=(),
        exc_info=None,
    )
    rendered = formatter.format(record)
    assert "sk-secret-12345" not in rendered
    assert "api_key=[REDACTED]" in rendered
    assert "\n" not in rendered
