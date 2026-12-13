"""Tests for Stage 4 Gmail OAuth 2.0 PKCE flow, Fernet encryption at rest, refresh, revocation, and endpoints."""

from __future__ import annotations

import asyncio
import sqlite3
import time
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import httpx
from cryptography.fernet import Fernet
from fastapi.testclient import TestClient

from app.adapters.ai.null_adapter import NullDeterministicAIAdapter
from app.adapters.threat_intel.mock_adapter import MockThreatIntelAdapter
from app.classification.context_classifier import ContextClassifier
from app.core.config import Settings
from app.core.exceptions import OAuthFlowError
from app.dependencies import (
    get_email_orchestrator,
    get_gmail_client,
    get_gmail_oauth_service,
)
from app.extraction.opportunity_extractor import OpportunityExtractionService
from app.integrations.gmail.gmail_client import GmailReadOnlyClient
from app.integrations.gmail.oauth_service import GMAIL_READONLY_SCOPE, GmailOAuthService
from app.main import create_app
from app.opportunity_intel.company_verification import CompanyVerificationService
from app.opportunity_intel.recruiter_verification import RecruiterVerificationService
from app.opportunity_intel.signal_engine import OpportunitySignalEngine
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.orchestrators.opportunity_pipeline import OpportunityAnalysisOrchestrator
from app.orchestrators.url_pipeline import SharedUrlScanPipeline
from app.risk.policy import RiskPolicyEngine
from app.security.ssrf_guard import SafeHttpClient, make_dns_resolver
from app.security.token_vault import TokenVault
from app.services.domain_dns import DnsRecordsSnapshot, DomainDnsService
from app.services.email_auth import EmailAuthenticationService
from app.services.redirect_analysis import RedirectAnalysisService
from app.services.threat_intel import ThreatIntelService
from app.services.url_normalization import UrlNormalizationService
from app.storage.database import init_sqlite_schema
from app.storage.repositories import (
    EncryptedGmailTokenRecord,
    SqliteGmailOAuthRepository,
    SqliteThreatCacheRepository,
)


def _make_oauth_service(
    tmp_path: Path,
    *,
    transport: httpx.AsyncBaseTransport | None = None,
) -> tuple[GmailOAuthService, SqliteGmailOAuthRepository, str]:
    db_path = str(tmp_path / "gmail_oauth.db")
    init_sqlite_schema(db_path)
    repo = SqliteGmailOAuthRepository(db_path)
    vault = TokenVault(Fernet.generate_key().decode("ascii"))
    svc = GmailOAuthService(
        client_id="client-id-123",
        client_secret="client-secret-xyz",
        redirect_uri="http://127.0.0.1:8000/api/v1/integrations/gmail/callback",
        token_vault=vault,
        oauth_repo=repo,
        transport=transport,
    )
    return svc, repo, db_path


def test_oauth_start_callback_encrypted_storage_and_single_use_state(tmp_path: Path) -> None:
    def google_handler(req: httpx.Request) -> httpx.Response:
        if "oauth2.googleapis.com/token" in str(req.url):
            return httpx.Response(
                200,
                json={
                    "access_token": "ya29.secret-access-token",
                    "refresh_token": "1//secret-refresh-token",
                    "expires_in": 3600,
                    "scope": GMAIL_READONLY_SCOPE,
                },
            )
        if "gmail/v1/users/me/profile" in str(req.url):
            return httpx.Response(200, json={"emailAddress": "student@example.edu"})
        return httpx.Response(404)

    svc, _repo, db_path = _make_oauth_service(
        tmp_path,
        transport=httpx.MockTransport(google_handler),
    )

    started = asyncio.run(svc.start_authorization())
    parsed = parse_qs(urlsplit(started.authorization_url).query)
    assert parsed["scope"] == [GMAIL_READONLY_SCOPE]
    assert parsed["code_challenge_method"] == ["S256"]

    status = asyncio.run(svc.handle_callback(state=started.state, code="auth-code-123"))
    assert status.connected is True
    assert status.account_email == "student@example.edu"
    assert status.scope == GMAIL_READONLY_SCOPE

    # Verify tokens are encrypted at rest (no plaintext refresh/access token in SQLite)
    with sqlite3.connect(db_path) as conn:
        row = conn.execute(
            "SELECT encrypted_refresh_token, encrypted_access_token FROM gmail_oauth_tokens WHERE connection_id='default'"
        ).fetchone()
    assert row is not None
    assert "secret-refresh-token" not in row[0]
    assert "secret-access-token" not in row[1]

    # Reusing the same state must fail
    try:
        asyncio.run(svc.handle_callback(state=started.state, code="auth-code-123"))
        assert False, "Expected OAuthFlowError on state reuse"
    except OAuthFlowError:
        pass


def test_oauth_invalid_state_and_callback_error(tmp_path: Path) -> None:
    svc, _repo, _db = _make_oauth_service(tmp_path)

    try:
        asyncio.run(svc.handle_callback(state="bogus-state", code="code"))
        assert False, "Expected OAuthFlowError"
    except OAuthFlowError as exc:
        assert "Invalid or expired" in exc.message

    try:
        asyncio.run(svc.handle_callback(state=None, code=None, error="access_denied"))
        assert False, "Expected OAuthFlowError"
    except OAuthFlowError as exc:
        assert "access_denied" in exc.message


def test_oauth_token_expiration_refresh_failure_and_revocation(tmp_path: Path) -> None:
    revoke_called = {"called": False}
    should_fail_refresh = {"fail": False}

    def handler(req: httpx.Request) -> httpx.Response:
        if "oauth2.googleapis.com/token" in str(req.url):
            if should_fail_refresh["fail"]:
                return httpx.Response(400, json={"error": "invalid_grant"})
            return httpx.Response(
                200,
                json={"access_token": "ya29.refreshed-token", "expires_in": 3600},
            )
        if "oauth2.googleapis.com/revoke" in str(req.url):
            revoke_called["called"] = True
            return httpx.Response(200)
        return httpx.Response(404)

    svc, repo, _db = _make_oauth_service(tmp_path, transport=httpx.MockTransport(handler))
    asyncio.run(
        repo.save_tokens(
            EncryptedGmailTokenRecord(
                connection_id="default",
                account_email="user@example.com",
                scope=GMAIL_READONLY_SCOPE,
                encrypted_refresh_token=svc._vault.encrypt("1//stored-refresh"),
                encrypted_access_token=svc._vault.encrypt("ya29.expired"),
                expires_at_epoch=int(time.time()) - 100,
                updated_at="2026-12-12T00:00:00Z",
            )
        )
    )

    # Expired token refreshes cleanly
    token = asyncio.run(svc.get_valid_access_token())
    assert token == "ya29.refreshed-token"

    # Force expiry + refresh failure
    asyncio.run(
        repo.save_tokens(
            EncryptedGmailTokenRecord(
                connection_id="default",
                account_email="user@example.com",
                scope=GMAIL_READONLY_SCOPE,
                encrypted_refresh_token=svc._vault.encrypt("1//revoked-refresh"),
                encrypted_access_token=svc._vault.encrypt("ya29.expired"),
                expires_at_epoch=int(time.time()) - 100,
                updated_at="2026-12-12T00:00:00Z",
            )
        )
    )
    should_fail_refresh["fail"] = True
    try:
        asyncio.run(svc.get_valid_access_token())
        assert False, "Expected OAuthFlowError on refresh failure"
    except OAuthFlowError:
        pass

    # Disconnect revokes remotely and deletes local tokens
    disconnected, revoked_remotely = asyncio.run(svc.disconnect())
    assert disconnected is True
    assert revoked_remotely is True
    assert revoke_called["called"] is True
    assert asyncio.run(repo.get_tokens("default")) is None


def test_gmail_endpoints_enforce_auth_never_expose_tokens_and_analyze_selected_message(
    tmp_path: Path,
) -> None:
    import base64

    body_b64 = base64.urlsafe_b64encode(
        b"Guaranteed internship at Acme Corp! Pay Rs 1999 registration fee at https://evil-app.example/pay"
    ).decode("ascii")

    def gmail_api_handler(req: httpx.Request) -> httpx.Response:
        url = str(req.url)
        if url.endswith("/messages?maxResults=10"):
            return httpx.Response(200, json={"messages": [{"id": "msg_1"}]})
        if "format=metadata" in url:
            return httpx.Response(
                200,
                json={
                    "id": "msg_1",
                    "snippet": "Guaranteed internship...",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "hr@gmail.com"},
                            {"name": "Subject", "value": "Urgent Internship Offer"},
                        ]
                    },
                },
            )
        if "format=full" in url:
            return httpx.Response(
                200,
                json={
                    "id": "msg_1",
                    "payload": {
                        "headers": [
                            {"name": "From", "value": "hr@gmail.com"},
                            {"name": "Reply-To", "value": "scammer@proton.me"},
                            {"name": "Subject", "value": "Urgent Internship Offer"},
                            {"name": "Authentication-Results", "value": "mx.google.com; spf=pass; dkim=pass; dmarc=pass"},
                        ],
                        "parts": [
                            {"mimeType": "text/plain", "body": {"data": body_b64}},
                            {"filename": "offer_installer.exe", "mimeType": "application/octet-stream", "body": {"size": 2048}},
                        ],
                    },
                },
            )
        return httpx.Response(404)

    db_path = str(tmp_path / "gmail_api.db")
    init_sqlite_schema(db_path)
    oauth_svc, repo, _ = _make_oauth_service(tmp_path)
    asyncio.run(
        repo.save_tokens(
            EncryptedGmailTokenRecord(
                connection_id="client-1",
                account_email="student@example.edu",
                scope=GMAIL_READONLY_SCOPE,
                encrypted_refresh_token=oauth_svc._vault.encrypt("1//secret-refresh"),
                encrypted_access_token=oauth_svc._vault.encrypt("ya29.valid-access"),
                expires_at_epoch=int(time.time()) + 3600,
                updated_at="2026-12-12T00:00:00Z",
            )
        )
    )

    class _FakeDns:
        async def lookup(self, hostname: str, *, timeout_seconds: float) -> DnsRecordsSnapshot:
            return DnsRecordsSnapshot(a_records=["93.184.216.34"], mx_records=["mx.example"], txt_records=["v=spf1 -all"])

    async def _pub(_h: str, _p: int) -> list[str]:
        return ["93.184.216.34"]

    def _ok_http(_req: httpx.Request) -> httpx.Response:
        return httpx.Response(200, headers={"Content-Type": "text/html"}, content=b"<html></html>")

    safe_http = SafeHttpClient(dns_resolver=make_dns_resolver(_pub), transport=httpx.MockTransport(_ok_http))
    dns_svc = DomainDnsService(dns_adapter=_FakeDns(), safe_http_client=safe_http, rdap_enabled=False)
    norm = UrlNormalizationService()
    url_pipe = SharedUrlScanPipeline(
        normalizer=norm,
        threat_intel=ThreatIntelService(
            providers=[MockThreatIntelAdapter(malicious_urls={"https://evil-app.example/pay"})],
            cache_repo=SqliteThreatCacheRepository(db_path),
        ),
        domain_dns=dns_svc,
        redirect_analysis=RedirectAnalysisService(safe_http_client=safe_http),
        risk_policy=RiskPolicyEngine(),
    )
    opp_orch = OpportunityAnalysisOrchestrator(
        classifier=ContextClassifier(),
        extractor=OpportunityExtractionService(),
        signal_engine=OpportunitySignalEngine(),
        company_verifier=CompanyVerificationService(normalizer=norm, domain_dns=dns_svc, safe_http_client=safe_http),
        recruiter_verifier=RecruiterVerificationService(normalizer=norm, domain_dns=dns_svc),
        url_pipeline=url_pipe,
        risk_policy=RiskPolicyEngine(),
        ai_adapter=NullDeterministicAIAdapter(),
    )
    email_orch = EmailAnalysisOrchestrator(
        email_auth_service=EmailAuthenticationService(dns_adapter=_FakeDns()),
        opportunity_orchestrator=opp_orch,
        risk_policy=RiskPolicyEngine(),
    )

    settings = Settings(
        env="test",
        sqlite_path=db_path,
        require_api_auth=True,
        api_auth_tokens="ext-client-token",  # type: ignore[arg-type]
    )
    app = create_app(settings)
    app.dependency_overrides[get_gmail_oauth_service] = lambda: oauth_svc
    app.dependency_overrides[get_gmail_client] = lambda: GmailReadOnlyClient(
        transport=httpx.MockTransport(gmail_api_handler)
    )
    app.dependency_overrides[get_email_orchestrator] = lambda: email_orch

    with TestClient(app) as client:
        unauth = client.get("/api/v1/integrations/gmail/status")
        assert unauth.status_code == 401

        headers = {"Authorization": "Bearer ext-client-token"}
        status_resp = client.get("/api/v1/integrations/gmail/status", headers=headers)
        assert status_resp.status_code == 200
        assert status_resp.json()["connected"] is True
        assert "secret-refresh" not in status_resp.text
        assert "valid-access" not in status_resp.text

        msgs_resp = client.get("/api/v1/integrations/gmail/messages", headers=headers)
        assert msgs_resp.status_code == 200
        assert msgs_resp.json()["messages"][0]["message_id"] == "msg_1"

        analyze_resp = client.post(
            "/api/v1/integrations/gmail/analyze",
            headers=headers,
            json={"message_id": "msg_1", "consent_granted": True},
        )
        assert analyze_resp.status_code == 200
        report = analyze_resp.json()
        assert report["status"] == "KNOWN MALICIOUS"
        assert report["email_auth"]["from_reply_to_mismatch"] is True
        assert any(f["signal_code"] == "EMAIL_SUSPICIOUS_ATTACHMENT_TYPE" for f in report["findings"])
