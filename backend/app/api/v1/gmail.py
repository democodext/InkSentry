"""Authorized read-only Gmail OAuth 2.0 integration endpoints."""

from __future__ import annotations

import html

from fastapi import APIRouter, Depends, Query
from fastapi.responses import HTMLResponse

from app.api.auth import AuthContext, require_client_auth
from app.api.v1.analyze import bind_report_owner
from app.core.exceptions import InputValidationError, OAuthFlowError
from app.dependencies import (
    get_email_orchestrator,
    get_gmail_client,
    get_gmail_oauth_service,
    get_scan_metadata_repo,
)
from app.storage.repositories import SqliteScanMetadataRepository
from app.integrations.gmail.gmail_client import GmailReadOnlyClient
from app.integrations.gmail.oauth_service import GmailOAuthService
from app.orchestrators.email_pipeline import EmailAnalysisOrchestrator
from app.schemas.common import IngestionSource, InputType
from app.schemas.ingestion import (
    ConsentMetadata,
    ContentEnvelope,
    ExtractedLinkHint,
    GmailAnalyzeRequest,
    SourceProvenance,
)
from app.schemas.responses import (
    GmailConnectResponse,
    GmailDisconnectResponse,
    GmailMessagesResponse,
    GmailMessageSummaryDTO,
    GmailStatusResponse,
    RiskReportResponse,
)

router = APIRouter(prefix="/integrations/gmail", tags=["gmail"])


def _connection_id_for_auth(auth: AuthContext) -> str:
    """Bind Gmail OAuth ownership to the authenticated subject (never shared across testers)."""
    if auth.authenticated and auth.subject:
        return auth.subject
    return "default"


@router.post("/connect", response_model=GmailConnectResponse)
async def connect_gmail(
    auth: AuthContext = Depends(require_client_auth),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
) -> GmailConnectResponse:
    """Initiate official Google OAuth 2.0 PKCE flow with gmail.readonly scope."""
    started = await oauth.start_authorization(connection_id=_connection_id_for_auth(auth))
    return GmailConnectResponse(
        authorization_url=started.authorization_url,
        state=started.state,
        scope=started.scope,
        permissions_disclosure=started.permissions_disclosure,
    )


@router.get("/callback", response_class=HTMLResponse)
async def gmail_oauth_callback(
    state: str | None = Query(default=None),
    code: str | None = Query(default=None),
    error: str | None = Query(default=None),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
) -> HTMLResponse:
    """Google OAuth redirect callback validating state and storing encrypted tokens."""
    try:
        status = await oauth.handle_callback(state=state, code=code, error=error)
    except OAuthFlowError as exc:
        safe_msg = html.escape(exc.message)
        return HTMLResponse(
            status_code=400,
            content=(
                "<!doctype html><html><body style='font-family:sans-serif;background:#070c18;color:#e6edf7;padding:32px;'>"
                "<h2>inkSentry Gmail Authorization Failed</h2>"
                f"<p>{safe_msg}</p>"
                "<p>You may close this tab and return to the inkSentry extension.</p>"
                "</body></html>"
            ),
        )

    safe_email = html.escape(status.account_email or "connected mailbox")
    return HTMLResponse(
        status_code=200,
        content=(
            "<!doctype html><html><body style='font-family:sans-serif;background:#070c18;color:#e6edf7;padding:32px;'>"
            "<h2>inkSentry Gmail Connected (Read-Only)</h2>"
            f"<p>Authorized mailbox: <strong>{safe_email}</strong></p>"
            "<p>Scope: <code>gmail.readonly</code>. Refresh tokens remain encrypted on the backend and are never sent to the browser extension.</p>"
            "<p>You can close this tab and return to the inkSentry extension.</p>"
            "</body></html>"
        ),
    )


@router.get("/status", response_model=GmailStatusResponse)
async def gmail_status(
    auth: AuthContext = Depends(require_client_auth),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
) -> GmailStatusResponse:
    """Return safe mailbox connection status without exposing any tokens."""
    status = await oauth.get_status(connection_id=_connection_id_for_auth(auth))
    return GmailStatusResponse(
        configured=status.configured,
        connected=status.connected,
        account_email=status.account_email,
        scope=status.scope,
        permissions_summary=status.permissions_summary,
        oauth_setup_required=status.oauth_setup_required,
    )


@router.post("/disconnect", response_model=GmailDisconnectResponse)
async def disconnect_gmail(
    auth: AuthContext = Depends(require_client_auth),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
) -> GmailDisconnectResponse:
    """Revoke Gmail token at Google and delete encrypted tokens locally."""
    disconnected, revoked_remotely = await oauth.disconnect(connection_id=_connection_id_for_auth(auth))
    return GmailDisconnectResponse(
        disconnected=disconnected,
        revoked_remotely=revoked_remotely,
    )


@router.get("/messages", response_model=GmailMessagesResponse)
async def list_gmail_messages(
    max_results: int = Query(default=10, ge=1, le=20),
    q: str | None = Query(default=None, max_length=200),
    auth: AuthContext = Depends(require_client_auth),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
    gmail_client: GmailReadOnlyClient = Depends(get_gmail_client),
) -> GmailMessagesResponse:
    """List recent Gmail message metadata on demand for user selection (no silent mailbox scan)."""
    conn_id = _connection_id_for_auth(auth)
    status = await oauth.get_status(connection_id=conn_id)
    access_token = await oauth.get_valid_access_token(connection_id=conn_id)
    summaries = await gmail_client.list_messages(
        access_token,
        max_results=max_results,
        query=q,
    )
    return GmailMessagesResponse(
        account_email=status.account_email,
        messages=[
            GmailMessageSummaryDTO(
                message_id=s.message_id,
                thread_id=s.thread_id,
                subject=s.subject,
                sender=s.sender,
                date=s.date,
                snippet=s.snippet,
            )
            for s in summaries
        ],
    )


@router.post("/analyze", response_model=RiskReportResponse)
async def analyze_gmail_message(
    payload: GmailAnalyzeRequest,
    auth: AuthContext = Depends(require_client_auth),
    oauth: GmailOAuthService = Depends(get_gmail_oauth_service),
    gmail_client: GmailReadOnlyClient = Depends(get_gmail_client),
    email_orchestrator: EmailAnalysisOrchestrator = Depends(get_email_orchestrator),
    metadata_repo: SqliteScanMetadataRepository = Depends(get_scan_metadata_repo),
) -> RiskReportResponse:
    """Retrieve a single user-selected Gmail message and run full EmailAnalysisOrchestrator."""
    if not payload.consent_granted:
        raise InputValidationError("Explicit user consent is required to analyze Gmail messages.")

    access_token = await oauth.get_valid_access_token(connection_id=_connection_id_for_auth(auth))
    fetched = await gmail_client.fetch_message(access_token, payload.message_id)

    envelope = ContentEnvelope(
        input_type=InputType.EMAIL,
        provenance=SourceProvenance(
            source=IngestionSource.GMAIL_OAUTH,
            platform_hint="gmail",
        ),
        consent=ConsentMetadata(
            user_initiated=True,
            consent_granted=True,
            consent_scope="gmail_readonly_single",
        ),
        ai_consent=payload.ai_consent,
        title=fetched.subject,
        text_content=fetched.body_text,
        raw_headers=fetched.raw_headers,
        sender_email=fetched.sender_email,
        reply_to_email=fetched.reply_to_email,
        extracted_links=[ExtractedLinkHint(url=u) for u in fetched.extracted_links],
    )

    report = await email_orchestrator.analyze_email(envelope, attachments=fetched.attachments)
    await bind_report_owner(metadata_repo, report, auth)
    return report
