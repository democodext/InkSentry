"""Regression tests for Stage 5.1 Phase 3 — Hosted Deployment Readiness."""

from __future__ import annotations

from pathlib import Path
import sqlite3

from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.cli_backup import run_backup_cli
from app.cli_tokens import run_cli
from app.core.config import Settings
from app.main import create_app
from app.storage.database import init_sqlite_schema

_PEPPER = "p3pp3r-9f8e7d6c5b4a3210fedcba987654"
_VALID_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def test_production_rejects_placeholder_extension_cors_and_memory_sqlite() -> None:
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins="chrome-extension://<EXTENSION_ID>",
            token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            sqlite_path=":memory:",
            token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
        )


def test_production_disables_openapi_docs_and_readiness_checks_schema(tmp_path: Path) -> None:
    db_file = str(tmp_path / "prod_ready.db")
    settings = Settings(
        env="production",
        sqlite_path=db_file,
        cors_origins=_VALID_EXT_ORIGIN,
        token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/docs").status_code == 404
        assert client.get("/redoc").status_code == 404
        assert client.get("/openapi.json").status_code == 404

        health = client.get("/api/v1/health")
        ready = client.get("/api/v1/ready")
        assert health.status_code == 200
        assert ready.status_code == 200
        assert ready.json()["components"]["database"] == "ready"

    # If database path points to an empty uninitialized file (or directory), /ready returns 503
    bad_db = str(tmp_path / "missing_schema.db")
    sqlite3.connect(bad_db).close()
    bad_settings = Settings(
        env="production",
        sqlite_path=bad_db,
        cors_origins=_VALID_EXT_ORIGIN,
        token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
    )
    bad_app = create_app(bad_settings)
    # Probe /ready directly without running startup lifespan (simulating missing schema / DB failure)
    unlifespan_client = TestClient(bad_app)
    ready_fail = unlifespan_client.get("/api/v1/ready")
    assert ready_fail.status_code == 503
    assert ready_fail.json()["status"] == "degraded"
    assert ready_fail.json()["components"]["database"] == "unavailable"


def test_wal_shutdown_checkpoint_restart_persistence_and_online_backup(tmp_path: Path) -> None:
    db_file = str(tmp_path / "persist_restart.db")
    backup_file = str(tmp_path / "backup_snap.db")
    settings = Settings(
        env="production",
        sqlite_path=db_file,
        cors_origins=_VALID_EXT_ORIGIN,
        token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
    )
    init_sqlite_schema(db_file)
    issued = run_cli(["issue", "--tester-id", "tst_persist"], settings=settings)
    raw_token = str(issued["raw_token"])

    # Run first app instance, issue online backup while WAL exists, then cleanly shut down
    with TestClient(create_app(settings)) as client1:
        assert client1.get("/api/v1/ready").status_code == 200
        backup_res = run_backup_cli(["backup", "--dest", backup_file], settings=settings)
        assert backup_res["integrity"] == "ok"
        verify_res = run_backup_cli(["verify", "--path", backup_file], settings=settings)
        assert verify_res["schema_ready"] is True

    # Restart a fresh app instance against the same SQLite file -> token still authenticates
    with TestClient(create_app(settings)) as client2:
        assert client2.get("/api/v1/ready").status_code == 200
        unauth = client2.post("/api/v1/analyze/url", json={"url": "https://example.org"})
        assert unauth.status_code == 401
        bad = client2.post(
            "/api/v1/analyze/url",
            headers={"Authorization": f"Bearer {raw_token}"},
            json={"url": "not-a-url"},
        )
        # Reached input validation (authenticated cleanly after restart)
        assert bad.status_code == 422
