"""Security and regression tests for Stage 5.1 Phase 2 — Per-Tester Token Auth & Gmail Isolation."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta, timezone
import json
import logging
from pathlib import Path
import sqlite3
import time

from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
import httpx

from app.api.auth import AuthContext, require_client_auth
from app.api.error_handlers import register_exception_handlers
from app.api.middleware import (
    CorrelationAndSecurityHeadersMiddleware,
    InMemoryRateLimitMiddleware,
    SlidingWindowIpLimiter,
    resolve_client_ip,
)
from app.cli_tokens import run_cli
from app.core.config import Settings
from app.dependencies import get_gmail_client, get_gmail_oauth_service
from app.integrations.gmail.gmail_client import GmailReadOnlyClient
from app.integrations.gmail.oauth_service import GMAIL_READONLY_SCOPE, GmailOAuthService
from app.main import create_app
from app.security.token_vault import TokenVault
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    EncryptedGmailTokenRecord,
    SqliteBetaTokenRepository,
    SqliteGmailOAuthRepository,
)

_PEPPER = "p3pp3r-9f8e7d6c5b4a3210fedcba987654"
_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def _prod_settings(tmp_path: Path, **overrides: object) -> Settings:
    db_file = tmp_path / "beta_auth.db"
    defaults: dict[str, object] = {
        "env": "production",
        "sqlite_path": str(db_file),
        "cors_origins": _EXT_ORIGIN,
        "token_hash_pepper": _PEPPER,
        "failed_auth_limit_per_minute": 5,
    }
    defaults.update(overrides)
    return Settings(**defaults)  # type: ignore[arg-type]


def _make_protected_probe_app(settings: Settings) -> FastAPI:
    app = create_app(settings)

    @app.get("/api/v1/_whoami")
    async def _whoami(auth: AuthContext = Depends(require_client_auth)) -> dict[str, object]:
        return {
            "authenticated": auth.authenticated,
            "scheme": auth.auth_scheme,
            "subject": auth.subject,
        }

    return app


def test_unique_per_tester_tokens_authenticate_revocation_expiry_rotation_and_no_secret_leakage(
    tmp_path: Path,
    caplog,
) -> None:
    settings = _prod_settings(tmp_path)
    init_sqlite_schema(settings.sqlite_path)

    issued_a = run_cli(["issue", "--tester-id", "tst_alpha", "--ttl-days", "30"], settings=settings)
    issued_b = run_cli(["issue", "--tester-id", "tst_beta", "--ttl-days", "30"], settings=settings)
    tok_a = str(issued_a["raw_token"])
    tok_b = str(issued_b["raw_token"])
    assert tok_a != tok_b
    assert tok_a.startswith("inks_beta_")

    # Verify list command and SQLite database never store or return raw tokens
    listed = run_cli(["list"], settings=settings)
    assert listed["count"] == 2
    listed_json = json.dumps(listed)
    assert tok_a not in listed_json
    assert tok_b not in listed_json
    assert "token_hash" not in listed_json

    with sqlite3.connect(settings.sqlite_path) as conn:
        rows = conn.execute("SELECT token_id, tester_id, token_prefix, token_hash FROM beta_tester_tokens").fetchall()
    assert len(rows) == 2
    for row in rows:
        assert tok_a not in str(row)
        assert tok_b not in str(row)

    app = _make_protected_probe_app(settings)
    with caplog.at_level(logging.DEBUG):
        with TestClient(app) as client:
            r_a = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {tok_a}"})
            r_b = client.get("/api/v1/_whoami", headers={"X-InkSentry-Token": tok_b})
            assert r_a.status_code == 200
            assert r_a.json() == {"authenticated": True, "scheme": "tester_token", "subject": "tst_alpha"}
            assert r_b.status_code == 200
            assert r_b.json() == {"authenticated": True, "scheme": "tester_token", "subject": "tst_beta"}

            # Immediate revocation of Tester A only; Tester B continues working; generic 401 message matches bogus token
            rev = run_cli(["revoke", "--tester-id", "tst_alpha"], settings=settings)
            assert rev["revoked_count"] == 1

            r_a_revoked = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {tok_a}"})
            r_bogus = client.get("/api/v1/_whoami", headers={"Authorization": "Bearer inks_beta_bogus_unknown"})
            r_missing = client.get("/api/v1/_whoami")
            assert r_a_revoked.status_code == 401
            assert r_bogus.status_code == 401
            assert r_missing.status_code == 401
            assert r_a_revoked.json()["error"]["message"] == r_bogus.json()["error"]["message"] == r_missing.json()["error"]["message"]

            r_b_still_ok = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {tok_b}"})
            assert r_b_still_ok.status_code == 200

            # Token rotation invalidates previous B token and issues replacement for same tester_id
            rot = run_cli(["rotate", "--tester-id", "tst_beta", "--ttl-days", "15"], settings=settings)
            tok_b_new = str(rot["raw_token"])
            assert tok_b_new != tok_b
            assert rot["previous_revoked"] is True

            r_b_old = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {tok_b}"})
            r_b_new = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {tok_b_new}"})
            assert r_b_old.status_code == 401
            assert r_b_old.json()["error"]["message"] == r_bogus.json()["error"]["message"]
            assert r_b_new.status_code == 200
            assert r_b_new.json()["subject"] == "tst_beta"

            # Expired token rejection
            repo = SqliteBetaTokenRepository(settings.sqlite_path)
            past_now = datetime.now(timezone.utc) - timedelta(days=40)
            exp_tok = "inks_beta_expired_tester_token_sample_999"
            repo._issue_sync(tester_id="tst_exp", raw_token=exp_tok, pepper=_PEPPER, ttl_days=1, now=past_now)
            r_exp = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {exp_tok}"})
            assert r_exp.status_code == 401
            assert r_exp.json()["error"]["message"] == r_bogus.json()["error"]["message"]

    captured_logs = caplog.text
    assert tok_a not in captured_logs
    assert tok_b not in captured_logs
    assert tok_b_new not in captured_logs
    assert _PEPPER not in captured_logs


def test_legacy_static_tokens_disabled_by_default_in_production(tmp_path: Path) -> None:
    legacy_secret = "9f8e7d6c5b4a3210fedcba9876543210"
    settings = _prod_settings(tmp_path, api_auth_tokens=legacy_secret)
    init_sqlite_schema(settings.sqlite_path)
    app = _make_protected_probe_app(settings)
    with TestClient(app) as client:
        resp = client.get("/api/v1/_whoami", headers={"Authorization": f"Bearer {legacy_secret}"})
    assert resp.status_code == 401


def test_gmail_oauth_enforces_strict_per_tester_ownership_isolation(tmp_path: Path) -> None:
    settings = _prod_settings(
        tmp_path,
        gmail_client_id="123456789012-realclient.apps.googleusercontent.com",
        gmail_client_secret="real-gmail-secret-value-1234",
        gmail_redirect_uri="https://api.example.com/api/v1/integrations/gmail/callback",
        gmail_token_encryption_key=Fernet.generate_key().decode("ascii"),
    )
    init_sqlite_schema(settings.sqlite_path)
    tok_a = str(run_cli(["issue", "--tester-id", "tst_alice"], settings=settings)["raw_token"])
    tok_b = str(run_cli(["issue", "--tester-id", "tst_bob"], settings=settings)["raw_token"])

    def google_handler(req: httpx.Request) -> httpx.Response:
        url_str = str(req.url)
        if "oauth2.googleapis.com/token" in url_str:
            return httpx.Response(
                200,
                json={
                    "access_token": "ya29.alice-access",
                    "refresh_token": "1//alice-refresh",
                    "expires_in": 3600,
                    "scope": GMAIL_READONLY_SCOPE,
                },
            )
        if "gmail/v1/users/me/profile" in url_str:
            return httpx.Response(200, json={"emailAddress": "alice@example.org"})
        if "gmail/v1/users/me/messages" in url_str and not url_str.endswith("/messages"):
            return httpx.Response(
                200,
                json={"messages": [{"id": "m_alice_1", "threadId": "t_1"}], "resultSizeEstimate": 1},
            )
        if "gmail/v1/users/me/messages/m_alice_1" in url_str:
            return httpx.Response(
                200,
                json={
                    "id": "m_alice_1",
                    "threadId": "t_1",
                    "snippet": "Private Alice message",
                    "payload": {
                        "headers": [
                            {"name": "Subject", "value": "Alice Private"},
                            {"name": "From", "value": "sender@example.org"},
                        ]
                    },
                },
            )
        return httpx.Response(404)

    oauth_repo = SqliteGmailOAuthRepository(settings.sqlite_path)
    vault = TokenVault(settings.gmail_token_encryption_key.get_secret_value())  # type: ignore[union-attr]
    oauth_svc = GmailOAuthService(
        client_id=settings.gmail_client_id,
        client_secret=settings.gmail_client_secret.get_secret_value(),  # type: ignore[union-attr]
        redirect_uri=settings.gmail_redirect_uri,
        token_vault=vault,
        oauth_repo=oauth_repo,
        transport=httpx.MockTransport(google_handler),
    )
    app = create_app(settings)
    app.dependency_overrides[get_gmail_oauth_service] = lambda: oauth_svc
    app.dependency_overrides[get_gmail_client] = lambda: GmailReadOnlyClient(
        transport=httpx.MockTransport(google_handler)
    )

    with TestClient(app) as client:
        alice_hdr = {"Authorization": f"Bearer {tok_a}"}
        bob_hdr = {"Authorization": f"Bearer {tok_b}"}

        # Alice connects Gmail; Bob starts separate connect flow (must NOT overwrite Alice)
        start_a = client.post("/api/v1/integrations/gmail/connect", headers=alice_hdr)
        assert start_a.status_code == 200
        cb_a = client.get(
            "/api/v1/integrations/gmail/callback",
            params={"state": start_a.json()["state"], "code": "alice-code"},
        )
        assert cb_a.status_code == 200
        assert "alice@example.org" in cb_a.text

        # Alice sees her mailbox; Bob does NOT
        st_a = client.get("/api/v1/integrations/gmail/status", headers=alice_hdr)
        st_b = client.get("/api/v1/integrations/gmail/status", headers=bob_hdr)
        assert st_a.json()["connected"] is True
        assert st_a.json()["account_email"] == "alice@example.org"
        assert st_b.json()["connected"] is False
        assert st_b.json()["account_email"] is None

        # Bob cannot list or analyze Alice's messages
        msgs_b = client.get("/api/v1/integrations/gmail/messages", headers=bob_hdr)
        assert msgs_b.status_code == 400
        an_b = client.post(
            "/api/v1/integrations/gmail/analyze",
            headers=bob_hdr,
            json={"message_id": "m_alice_1", "consent_granted": True},
        )
        assert an_b.status_code == 400

        # Bob disconnecting does NOT disconnect Alice
        disc_b = client.post("/api/v1/integrations/gmail/disconnect", headers=bob_hdr)
        assert disc_b.status_code == 200
        assert disc_b.json()["disconnected"] is False
        st_a_after_bob = client.get("/api/v1/integrations/gmail/status", headers=alice_hdr)
        assert st_a_after_bob.json()["connected"] is True

        # Bob connecting his own mailbox does NOT overwrite Alice's mailbox
        asyncio.run(
            oauth_repo.save_tokens(
                EncryptedGmailTokenRecord(
                    connection_id="tst_bob",
                    account_email="bob@example.org",
                    scope=GMAIL_READONLY_SCOPE,
                    encrypted_refresh_token=vault.encrypt("1//bob-refresh"),
                    encrypted_access_token=vault.encrypt("ya29.bob-access"),
                    expires_at_epoch=int(time.time()) + 3600,
                    updated_at="2026-12-12T00:00:00Z",
                )
            )
        )
        assert client.get("/api/v1/integrations/gmail/status", headers=alice_hdr).json()["account_email"] == "alice@example.org"
        assert client.get("/api/v1/integrations/gmail/status", headers=bob_hdr).json()["account_email"] == "bob@example.org"


def test_trusted_proxy_ip_resolution_and_isolated_failed_auth_rate_limit(tmp_path: Path) -> None:
    # 1. Verify resolve_client_ip ignores X-Forwarded-For unless peer is a trusted proxy
    untrusted_scope = {
        "type": "http",
        "client": ("198.51.100.10", 12345),
        "headers": [(b"x-forwarded-for", b"203.0.113.99")],
    }
    trusted_nets = Settings(
        env="development",
        trusted_proxy_ips="10.0.0.0/8,127.0.0.1",
    ).parsed_trusted_proxy_networks
    assert resolve_client_ip(untrusted_scope, trusted_nets) == "198.51.100.10"

    trusted_scope_spoofed = {
        "type": "http",
        "client": ("10.0.0.5", 443),
        # Client sent fake '9.9.9.9' left-hand header; trusted proxy appended real peer '203.0.113.50'
        "headers": [(b"x-forwarded-for", b"9.9.9.9, 203.0.113.50, 10.0.0.2")],
    }
    assert resolve_client_ip(trusted_scope_spoofed, trusted_nets) == "203.0.113.50"

    # 2. Failed-auth limiter blocks attacker IP after 3 bad attempts without blocking legitimate tester on another IP
    settings = _prod_settings(
        tmp_path,
        trusted_proxy_ips="127.0.0.1,10.0.0.0/8",
        rate_limit_per_minute=100,
        failed_auth_limit_per_minute=3,
    )
    init_sqlite_schema(settings.sqlite_path)
    legit_tok = str(run_cli(["issue", "--tester-id", "tst_legit"], settings=settings)["raw_token"])

    app = _make_protected_probe_app(settings)

    async def _run_proxy_and_bruteforce_checks() -> None:
        # 2a. Requests arriving from trusted proxy 10.0.0.1 resolve X-Forwarded-For safely
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("10.0.0.1", 50000)),
            base_url="http://testserver",
        ) as proxy_client:
            for _ in range(3):
                bad = await proxy_client.get(
                    "/api/v1/_whoami",
                    headers={
                        "X-Forwarded-For": "198.51.100.77",
                        "Authorization": "Bearer inks_beta_wrong_guess",
                    },
                )
                assert bad.status_code == 401

            blocked = await proxy_client.get(
                "/api/v1/_whoami",
                headers={
                    "X-Forwarded-For": "198.51.100.77",
                    "Authorization": "Bearer inks_beta_wrong_guess",
                },
            )
            assert blocked.status_code == 429
            assert blocked.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
            assert "retry-after" in blocked.headers

            # Legitimate tester from another IP is NOT locked out (even if attacker tried guessing)
            legit_ok = await proxy_client.get(
                "/api/v1/_whoami",
                headers={
                    "X-Forwarded-For": "203.0.113.42",
                    "Authorization": f"Bearer {legit_tok}",
                },
            )
            assert legit_ok.status_code == 200
            assert legit_ok.json()["subject"] == "tst_legit"

        # 2b. Untrusted peer 198.51.100.77 spoofing X-Forwarded-For cannot bypass its existing failed-auth block
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("198.51.100.77", 50000)),
            base_url="http://testserver",
        ) as direct_attacker:
            r_bypass = await direct_attacker.get(
                "/api/v1/_whoami",
                headers={
                    "X-Forwarded-For": "203.0.113.200",
                    "Authorization": "Bearer inks_beta_wrong_guess",
                },
            )
            assert r_bypass.status_code == 429

    asyncio.run(_run_proxy_and_bruteforce_checks())
