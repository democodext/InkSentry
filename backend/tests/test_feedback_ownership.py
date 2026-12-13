"""Regression tests for Stage 5.1 Phase 2.1 — Scan & Feedback Ownership Enforcement."""

from __future__ import annotations

from pathlib import Path
import sqlite3
from uuid import uuid4

from fastapi.testclient import TestClient

from app.cli_tokens import run_cli
from app.core.config import Settings
from app.dependencies import (
    get_email_orchestrator,
    get_opportunity_orchestrator,
    get_url_scan_pipeline,
)
from app.main import create_app
from app.storage.database import init_sqlite_schema
from tests.test_opportunity_intel_and_verification import _build_orchestrator

_PEPPER = "p3pp3r-9f8e7d6c5b4a3210fedcba987654"
_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def _build_prod_app_with_mocked_intel(tmp_path: Path) -> tuple[TestClient, Settings, str, str]:
    db_file = str(tmp_path / "feedback_ownership.db")
    settings = Settings(
        env="production",
        sqlite_path=db_file,
        cors_origins=_EXT_ORIGIN,
        token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
    )
    init_sqlite_schema(db_file)
    tok_a = str(run_cli(["issue", "--tester-id", "tst_alice"], settings=settings)["raw_token"])
    tok_b = str(run_cli(["issue", "--tester-id", "tst_bob"], settings=settings)["raw_token"])

    opp_orch = _build_orchestrator(tmp_path)
    app = create_app(settings)
    app.dependency_overrides[get_opportunity_orchestrator] = lambda: opp_orch
    app.dependency_overrides[get_url_scan_pipeline] = lambda: opp_orch._url_pipeline
    # Reuse email_orch dependencies cleanly when needed via analyze endpoint
    return TestClient(app), settings, tok_a, tok_b


def test_feedback_ownership_enforced_across_testers_and_non_revealing_for_unknown_scans(
    tmp_path: Path,
) -> None:
    client, settings, tok_a, tok_b = _build_prod_app_with_mocked_intel(tmp_path)
    alice_hdr = {"Authorization": f"Bearer {tok_a}"}
    bob_hdr = {"Authorization": f"Bearer {tok_b}"}

    with client:
        # 1. Tester A runs a scan via /api/v1/analyze -> scan_id is bound to tst_alice
        scan_resp = client.post(
            "/api/v1/analyze",
            headers=alice_hdr,
            json={
                "input_type": "text",
                "provenance": {"source": "manual_paste"},
                "consent": {"consent_granted": True},
                "text_content": "Company: Acme Corp\nRole: Software Intern\nApply at https://acmecorp.example/careers",
            },
        )
        assert scan_resp.status_code == 200
        scan_id_a = scan_resp.json()["scan_id"]

        with sqlite3.connect(settings.sqlite_path) as conn:
            row = conn.execute(
                "SELECT owner_subject FROM scan_audit_metadata WHERE scan_id = ?",
                (scan_id_a,),
            ).fetchone()
        assert row == ("tst_alice",)

        # 2. Tester A can submit and read feedback for their own scan
        post_a = client.post(
            "/api/v1/reports/feedback",
            headers=alice_hdr,
            json={
                "scan_id": scan_id_a,
                "verdict": "looks_legitimate",
                "context_category": "internship_opportunity",
                "note": "Verified on official career portal.",
            },
        )
        assert post_a.status_code == 200
        assert post_a.json()["verdict"] == "looks_legitimate"

        get_a = client.get(f"/api/v1/reports/{scan_id_a}/feedback", headers=alice_hdr)
        assert get_a.status_code == 200
        assert len(get_a.json()) == 1

        # 3. Tester B cannot submit feedback or modify/overwrite Tester A's feedback, nor read it
        post_b = client.post(
            "/api/v1/reports/feedback",
            headers=bob_hdr,
            json={
                "scan_id": scan_id_a,
                "verdict": "confirmed_fraudulent",
                "note": "Attempted cross-tester overwrite",
            },
        )
        get_b = client.get(f"/api/v1/reports/{scan_id_a}/feedback", headers=bob_hdr)
        assert post_b.status_code == 403
        assert get_b.status_code == 403
        assert post_b.json()["error"]["code"] == "FORBIDDEN"
        assert get_b.json()["error"]["code"] == "FORBIDDEN"

        # Confirm Tester A's feedback remains intact and unaltered
        get_a_after = client.get(f"/api/v1/reports/{scan_id_a}/feedback", headers=alice_hdr)
        assert len(get_a_after.json()) == 1
        assert get_a_after.json()[0]["verdict"] == "looks_legitimate"

        # 4. Unknown scan_id returns byte-for-byte identical error code & message (no existence oracle)
        unknown_id = str(uuid4())
        post_unknown = client.post(
            "/api/v1/reports/feedback",
            headers=bob_hdr,
            json={"scan_id": unknown_id, "verdict": "suspicious"},
        )
        get_unknown = client.get(f"/api/v1/reports/{unknown_id}/feedback", headers=bob_hdr)
        assert post_unknown.status_code == 403
        assert get_unknown.status_code == 403
        assert post_unknown.json()["error"]["code"] == post_b.json()["error"]["code"]
        assert post_unknown.json()["error"]["message"] == post_b.json()["error"]["message"]
        assert get_unknown.json()["error"]["code"] == get_b.json()["error"]["code"]
        assert get_unknown.json()["error"]["message"] == get_b.json()["error"]["message"]


def test_sqlite_migration_adds_owner_subject_and_fails_closed_for_unowned_legacy_rows_in_prod(
    tmp_path: Path,
) -> None:
    db_file = str(tmp_path / "legacy_pre_phase21.db")
    legacy_scan_id = str(uuid4())
    legacy_assertion_id = str(uuid4())

    # Simulate an older pre-Phase 2.1 SQLite schema without owner_subject
    with sqlite3.connect(db_file) as conn:
        conn.executescript(
            """
            CREATE TABLE scan_audit_metadata (
                scan_id TEXT PRIMARY KEY,
                input_type TEXT NOT NULL,
                status TEXT NOT NULL,
                finding_codes_json TEXT NOT NULL,
                checked_at TEXT NOT NULL
            );
            CREATE TABLE scan_user_assertions (
                assertion_id TEXT PRIMARY KEY,
                scan_id TEXT NOT NULL,
                verdict TEXT NOT NULL,
                context_category TEXT,
                redacted_note TEXT,
                reported_at TEXT NOT NULL
            );
            """
        )
        conn.execute(
            "INSERT INTO scan_audit_metadata VALUES (?, 'url', 'NEEDS VERIFICATION', '[]', '2026-12-01T00:00:00Z')",
            (legacy_scan_id,),
        )
        conn.execute(
            "INSERT INTO scan_user_assertions VALUES (?, ?, 'suspicious', 'url', 'Legacy note', '2026-12-01T00:01:00Z')",
            (legacy_assertion_id, legacy_scan_id),
        )
        conn.commit()

    # Running init_sqlite_schema safely migrates without dropping existing rows
    init_sqlite_schema(db_file)
    with sqlite3.connect(db_file) as conn:
        meta_cols = {row[1] for row in conn.execute("PRAGMA table_info(scan_audit_metadata)").fetchall()}
        assert "owner_subject" in meta_cols
        assert conn.execute("SELECT owner_subject FROM scan_audit_metadata WHERE scan_id = ?", (legacy_scan_id,)).fetchone() == (None,)

    # In authenticated production mode, legacy unowned (NULL owner) scans fail closed (403)
    prod_settings = Settings(
        env="production",
        sqlite_path=db_file,
        cors_origins=_EXT_ORIGIN,
        token_hash_pepper=_PEPPER,  # type: ignore[arg-type]
    )
    tok = str(run_cli(["issue", "--tester-id", "tst_prod"], settings=prod_settings)["raw_token"])
    with TestClient(create_app(prod_settings)) as prod_client:
        r_get = prod_client.get(
            f"/api/v1/reports/{legacy_scan_id}/feedback",
            headers={"Authorization": f"Bearer {tok}"},
        )
        r_post = prod_client.post(
            "/api/v1/reports/feedback",
            headers={"Authorization": f"Bearer {tok}"},
            json={"scan_id": legacy_scan_id, "verdict": "looks_legitimate"},
        )
        assert r_get.status_code == 403
        assert r_post.status_code == 403

    # In local dev_open mode, legacy NULL-owner rows and fresh local feedback still work cleanly
    dev_settings = Settings(env="development", sqlite_path=db_file)
    with TestClient(create_app(dev_settings)) as dev_client:
        dev_get = dev_client.get(f"/api/v1/reports/{legacy_scan_id}/feedback")
        assert dev_get.status_code == 200
        assert len(dev_get.json()) == 1
        dev_post = dev_client.post(
            "/api/v1/reports/feedback",
            json={"scan_id": str(uuid4()), "verdict": "suspicious", "note": "Local dev note"},
        )
        assert dev_post.status_code == 200
