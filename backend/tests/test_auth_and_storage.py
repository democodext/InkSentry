"""Tests for API authentication boundary, bounded rate limiter, and SQLite repositories."""

from __future__ import annotations

import asyncio
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.api.auth import AuthContext, require_client_auth
from app.api.error_handlers import register_exception_handlers
from app.api.middleware import CorrelationAndSecurityHeadersMiddleware, InMemoryRateLimitMiddleware
from app.core.config import Settings
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    ScanMetadataRecord,
    SqliteScanMetadataRepository,
    SqliteThreatCacheRepository,
    hash_cache_key,
)


def _make_auth_app(tmp_path: Path, *, require_auth: bool, tokens: str | None) -> FastAPI:
    app = FastAPI()
    app.state.settings = Settings(
        env="test",
        sqlite_path=str(tmp_path / "auth.db"),
        require_api_auth=require_auth,
        api_auth_tokens=tokens,  # type: ignore[arg-type]
    )
    app.add_middleware(CorrelationAndSecurityHeadersMiddleware)
    register_exception_handlers(app)

    @app.get("/api/v1/_protected")
    async def _protected(auth: AuthContext = Depends(require_client_auth)) -> dict[str, object]:
        return {"authenticated": auth.authenticated, "subject": auth.subject}

    return app


def test_api_auth_enforces_tokens_when_enabled(tmp_path: Path) -> None:
    app = _make_auth_app(tmp_path, require_auth=True, tokens="tok-alpha,tok-beta")
    with TestClient(app) as client:
        missing = client.get("/api/v1/_protected")
        wrong = client.get("/api/v1/_protected", headers={"Authorization": "Bearer wrong"})
        ok_bearer = client.get("/api/v1/_protected", headers={"Authorization": "Bearer tok-alpha"})
        ok_header = client.get("/api/v1/_protected", headers={"X-InkSentry-Token": "tok-beta"})

    assert missing.status_code == 401
    assert missing.json()["error"]["code"] == "UNAUTHORIZED"
    assert wrong.status_code == 401
    assert ok_bearer.status_code == 200
    assert ok_bearer.json() == {"authenticated": True, "subject": "client-1"}
    assert ok_header.status_code == 200
    assert ok_header.json() == {"authenticated": True, "subject": "client-2"}


def test_rate_limiter_bounds_tracked_ip_memory() -> None:
    inner = FastAPI()

    @inner.get("/ping")
    async def _ping() -> dict[str, bool]:
        return {"ok": True}

    limiter = InMemoryRateLimitMiddleware(inner, requests_per_minute=5, max_tracked_ips=100)
    for idx in range(150):
        scope = {
            "type": "http",
            "method": "GET",
            "path": "/ping",
            "headers": [],
            "client": (f"198.51.100.{idx}", 12345),
            "query_string": b"",
            "scheme": "http",
            "server": ("testserver", 80),
        }

        async def _recv():
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(_msg):
            return None

        asyncio.run(limiter(scope, _recv, _send))

    assert len(limiter._hits) <= 100


def test_sqlite_threat_cache_hashes_keys_and_expires_ttl(tmp_path: Path) -> None:
    db_path = str(tmp_path / "cache.db")
    init_sqlite_schema(db_path)
    repo = SqliteThreatCacheRepository(db_path)

    raw_url = "https://sensitive-token-url.example/reset?token=secret123"
    asyncio.run(repo.set_entry(raw_url, "urlhaus", {"malicious": False}, ttl_seconds=60))

    hit = asyncio.run(repo.get_valid(raw_url))
    assert hit is not None
    assert hit.provider == "urlhaus"
    assert hit.verdict == {"malicious": False}
    assert hit.cache_key_sha256 == hash_cache_key(raw_url)

    # Confirm plaintext URL is not stored in the cache table key
    with sqlite3.connect(db_path) as conn:
        rows = conn.execute("SELECT cache_key_sha256 FROM threat_cache").fetchall()
    assert rows == [(hash_cache_key(raw_url),)]

    # Insert already-expired entry and verify get_valid & purge_expired
    expired_url = "https://expired.example/"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            "INSERT INTO threat_cache VALUES (?, ?, ?, ?)",
            (hash_cache_key(expired_url), "webrisk", '{"malicious": true}', 1),
        )
        conn.commit()

    assert asyncio.run(repo.get_valid(expired_url)) is None
    purged = asyncio.run(repo.purge_expired())
    assert purged == 1


def test_sqlite_scan_metadata_repository_lists_and_enforces_retention(tmp_path: Path) -> None:
    db_path = str(tmp_path / "meta.db")
    init_sqlite_schema(db_path)
    repo = SqliteScanMetadataRepository(db_path)

    now = datetime.now(timezone.utc)
    old_ts = (now - timedelta(days=45)).isoformat()
    recent_ts = now.isoformat()

    asyncio.run(
        repo.save_metadata(
            ScanMetadataRecord(
                scan_id="scan-old",
                input_type="url",
                status="NO KNOWN THREAT DETECTED",
                finding_codes=[],
                checked_at=old_ts,
            )
        )
    )
    asyncio.run(
        repo.save_metadata(
            ScanMetadataRecord(
                scan_id="scan-new",
                input_type="email",
                status="HIGH RISK / SUSPICIOUS",
                finding_codes=["RULE_FEE_01"],
                checked_at=recent_ts,
            )
        )
    )

    recent = asyncio.run(repo.list_recent(limit=10))
    assert [r.scan_id for r in recent] == ["scan-new", "scan-old"]

    deleted = asyncio.run(repo.purge_older_than(retention_days=30))
    assert deleted == 1
    after = asyncio.run(repo.list_recent(limit=10))
    assert [r.scan_id for r in after] == ["scan-new"]
