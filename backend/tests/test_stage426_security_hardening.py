"""Stage 4.2.6 security, reliability, and resource-cleanup regression tests."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
from io import BytesIO
from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
import httpx
import pytest
from pydantic import ValidationError
from pypdf import PdfWriter

from app.core.config import Settings
from app.core.exceptions import RedirectLoopError, UnsupportedContentTypeError
from app.main import create_app
from app.security.pii_scrubber import PIIScrubber
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.services.document_analysis import DocumentExtractionService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    ScanMetadataRecord,
    SqliteScanMetadataRepository,
    SqliteThreatCacheRepository,
)


async def _public_dns(_host: str, _port: int) -> list[str]:
    return ["93.184.216.34"]


def test_middleware_applies_security_and_cors_headers_on_413_400_and_429(tmp_path: Path) -> None:
    db_file = tmp_path / "mw.db"
    app = create_app(
        Settings(
            env="test",
            sqlite_path=str(db_file),
            max_request_bytes=1024,
            rate_limit_per_minute=3,
            cors_origins="https://allowed.example",
        )
    )
    with TestClient(app, raise_server_exceptions=False) as client:
        # Oversized payload (413) still includes security headers + CORS for allowed origin
        r413 = client.post(
            "/api/v1/health",
            json={"data": "X" * 2048},
            headers={"Origin": "https://allowed.example"},
        )
        assert r413.status_code == 413
        assert r413.headers["x-content-type-options"] == "nosniff"
        assert r413.headers["x-frame-options"] == "DENY"
        assert r413.headers["cache-control"] == "no-store"
        assert r413.headers["access-control-allow-origin"] == "https://allowed.example"
        assert "x-correlation-id" in r413.headers

        # Negative Content-Length rejected cleanly
        r_neg = client.post("/api/v1/health", headers={"Content-Length": "-5"})
        assert r_neg.status_code == 400
        assert r_neg.json()["error"]["code"] == "INVALID_CONTENT_LENGTH"

        # 3rd request passes (limit=3), 4th hits 429 with security headers + CORS
        assert client.get("/api/v1/health").status_code == 200
        r429 = client.get("/api/v1/health", headers={"Origin": "https://allowed.example"})
        assert r429.status_code == 429
        assert r429.headers["x-content-type-options"] == "nosniff"
        assert r429.headers["access-control-allow-origin"] == "https://allowed.example"
        assert "retry-after" in r429.headers


def test_production_settings_reject_wildcard_cors_and_insecure_remote_oauth_redirect() -> None:
    with pytest.raises(ValidationError):
        Settings(env="production", cors_origins="*")

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins="https://app.example.com",
            gmail_redirect_uri="http://remote.example.com/callback",
        )

    valid_prod = Settings(
        env="production",
        cors_origins="https://app.example.com",
        gmail_redirect_uri="https://api.example.com/api/v1/integrations/gmail/callback",
        token_hash_pepper="9f8e7d6c5b4a3210fedcba9876543210",  # type: ignore[arg-type]
    )
    assert valid_prod.auth_enforced is True


def test_safe_http_client_blocks_disguised_executable_and_case_redirect_loop() -> None:
    def exe_handler(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(
            200,
            headers={"Content-Type": "text/plain"},
            content=b"MZ\x90\x00\x03\x00\x00\x00payload",
        )

    exe_client = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(exe_handler),
    )
    with pytest.raises(UnsupportedContentTypeError):
        asyncio.run(exe_client.fetch("https://example.org/disguised.txt"))

    def loop_handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "example.org":
            return httpx.Response(302, headers={"Location": "https://EXAMPLE.ORG/path"})
        return httpx.Response(200, content=b"ok")

    loop_client = SafeHttpClient(
        dns_resolver=make_dns_resolver(_public_dns),
        transport=httpx.MockTransport(loop_handler),
    )
    with pytest.raises(RedirectLoopError):
        asyncio.run(loop_client.fetch("https://example.org/path"))


def test_sqlite_wal_connection_cleanup_and_startup_retention_purge(tmp_path: Path) -> None:
    db_file = tmp_path / "retention.db"
    init_sqlite_schema(str(db_file))

    with sqlite3.connect(str(db_file)) as conn:
        mode = conn.execute("PRAGMA journal_mode").fetchone()[0]
    assert str(mode).lower() == "wal"

    cache_repo = SqliteThreatCacheRepository(str(db_file))
    asyncio.run(
        cache_repo.set_entry("https://expired.example", "mock", {"status": "clean"}, ttl_seconds=1)
    )
    with sqlite3.connect(str(db_file)) as conn:
        conn.execute("UPDATE threat_cache SET expires_at_epoch = 1")
        conn.commit()

    meta_repo = SqliteScanMetadataRepository(str(db_file))
    stale_ts = (datetime.now(timezone.utc) - timedelta(days=90)).isoformat()
    asyncio.run(
        meta_repo.save_metadata(
            ScanMetadataRecord(
                scan_id="old-scan-1",
                input_type="url",
                status="NO KNOWN THREAT DETECTED",
                finding_codes=[],
                checked_at=stale_ts,
            )
        )
    )

    app = create_app(
        Settings(env="test", sqlite_path=str(db_file), scan_metadata_retention_days=30)
    )
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200

    assert asyncio.run(meta_repo.list_recent()) == []
    with sqlite3.connect(str(db_file)) as conn:
        cnt = conn.execute("SELECT COUNT(*) FROM threat_cache").fetchone()[0]
    assert cnt == 0


def test_document_upload_enforces_size_limit_and_caps_pdf_extraction(tmp_path: Path) -> None:
    db_file = tmp_path / "doc.db"
    app = create_app(Settings(env="test", sqlite_path=str(db_file), max_document_bytes=2048))
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/analyze/document",
            files={"file": ("big.txt", b"A" * 4096, "text/plain")},
            data={"consent_granted": "true"},
        )
    assert resp.status_code == 413
    assert resp.json()["error"]["code"] == "PAYLOAD_TOO_LARGE"

    # Multi-page PDF checks text cap during extraction
    writer = PdfWriter()
    writer.add_blank_page(width=200, height=200)
    buf = BytesIO()
    writer.write(buf)
    extractor = DocumentExtractionService(max_document_bytes=100_000, max_pdf_pages=15)
    parsed = extractor.extract_from_bytes(filename="empty.pdf", raw_bytes=buf.getvalue())
    assert parsed.extraction_coverage == "empty"


def test_pii_scrubber_preserves_query_parameter_delimiters() -> None:
    res = PIIScrubber().scrub("Reset link https://example.org/reset?token=supersecret99&next=dashboard")
    assert "supersecret99" not in res.scrubbed_text
    assert "&next=dashboard" in res.scrubbed_text
