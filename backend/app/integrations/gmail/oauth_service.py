"""Official Google OAuth 2.0 (gmail.readonly) flow and encrypted token management."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from urllib.parse import urlencode

import httpx

from app.core.exceptions import OAuthConfigurationError, OAuthFlowError
from app.core.logging import get_logger
from app.security.token_vault import TokenVault
from app.storage.repositories import (
    EncryptedGmailTokenRecord,
    OAuthStateRecord,
    SqliteGmailOAuthRepository,
)

GMAIL_READONLY_SCOPE = "https://www.googleapis.com/auth/gmail.readonly"
_GOOGLE_AUTH_URL = "https://accounts.google.com/o/oauth2/v2/auth"
_GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token"
_GOOGLE_REVOKE_URL = "https://oauth2.googleapis.com/revoke"
_GOOGLE_PROFILE_URL = "https://gmail.googleapis.com/gmail/v1/users/me/profile"

logger = get_logger("inksentry.gmail.oauth")


def _pkce_s256(verifier: str) -> str:
    digest = hashlib.sha256(verifier.encode("ascii")).digest()
    return base64.urlsafe_b64encode(digest).decode("ascii").rstrip("=")


@dataclass(frozen=True, slots=True)
class GmailConnectionStatus:
    """Safe non-secret status returned to the client/extension (never contains tokens)."""

    configured: bool
    connected: bool
    account_email: str | None
    scope: str | None
    permissions_summary: str
    oauth_setup_required: bool


@dataclass(frozen=True, slots=True)
class GmailAuthorizationStart:
    """Authorization URL and one-time state returned to initiate OAuth."""

    authorization_url: str
    state: str
    scope: str
    permissions_disclosure: str


class GmailOAuthService:
    """Manages official Google OAuth 2.0 PKCE flow and encrypted refresh tokens."""

    def __init__(
        self,
        *,
        client_id: str | None,
        client_secret: str | None,
        redirect_uri: str,
        token_vault: TokenVault,
        oauth_repo: SqliteGmailOAuthRepository,
        timeout_seconds: float = 8.0,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._client_id = client_id.strip() if client_id else ""
        self._client_secret = client_secret.strip() if client_secret else ""
        self._redirect_uri = redirect_uri.strip()
        self._vault = token_vault
        self._repo = oauth_repo
        self._timeout = timeout_seconds
        self._transport = transport

    @property
    def is_configured(self) -> bool:
        """Whether OAuth client credentials are configured."""
        return bool(self._client_id and self._client_secret and self._redirect_uri)

    async def get_status(self, connection_id: str = "default") -> GmailConnectionStatus:
        """Return safe mailbox connection status without exposing any tokens."""
        record = await self._repo.get_tokens(connection_id)
        return GmailConnectionStatus(
            configured=self.is_configured,
            connected=record is not None,
            account_email=record.account_email if record else None,
            scope=record.scope if record else None,
            permissions_summary=(
                "Read-only Gmail access (gmail.readonly) for user-selected message analysis only. "
                "Cannot send, modify, or delete emails."
            ),
            oauth_setup_required=not self.is_configured,
        )

    async def start_authorization(self, connection_id: str = "default") -> GmailAuthorizationStart:
        """Generate PKCE challenge and cryptographic OAuth state for Google consent screen."""
        if not self.is_configured:
            raise OAuthConfigurationError(
                "Gmail OAuth is not configured. Set INKSENTRY_GMAIL_CLIENT_ID and "
                "INKSENTRY_GMAIL_CLIENT_SECRET on the backend."
            )

        state = secrets.token_urlsafe(24)
        code_verifier = secrets.token_urlsafe(48)
        expires_at = int(time.time()) + 600  # 10-minute state lifetime

        await self._repo.save_state(
            OAuthStateRecord(
                state=state,
                code_verifier=code_verifier,
                connection_id=connection_id,
                expires_at_epoch=expires_at,
            )
        )

        params = {
            "client_id": self._client_id,
            "redirect_uri": self._redirect_uri,
            "response_type": "code",
            "scope": GMAIL_READONLY_SCOPE,
            "access_type": "offline",
            "prompt": "consent",
            "include_granted_scopes": "false",
            "state": state,
            "code_challenge": _pkce_s256(code_verifier),
            "code_challenge_method": "S256",
        }
        auth_url = f"{_GOOGLE_AUTH_URL}?{urlencode(params)}"
        logger.info("gmail_oauth_started", extra={"event": "gmail_oauth_started"})

        return GmailAuthorizationStart(
            authorization_url=auth_url,
            state=state,
            scope=GMAIL_READONLY_SCOPE,
            permissions_disclosure=(
                "inkSentry requests read-only access (gmail.readonly) solely to analyze emails "
                "you explicitly select. It cannot send, edit, or delete emails."
            ),
        )

    async def handle_callback(
        self,
        *,
        state: str | None,
        code: str | None,
        error: str | None = None,
    ) -> GmailConnectionStatus:
        """Validate OAuth state, exchange code, verify scope, and store encrypted tokens."""
        if error:
            if state:
                await self._repo.consume_state(state)
            raise OAuthFlowError(f"Google OAuth authorization failed or was declined ({error}).")

        if not state or not code:
            raise OAuthFlowError("OAuth callback missing required 'state' or 'code' parameter.")

        state_record = await self._repo.consume_state(state)
        if state_record is None or not state_record.connection_id:
            raise OAuthFlowError("Invalid or expired OAuth state parameter.")

        if not self.is_configured:
            raise OAuthConfigurationError("Gmail OAuth credentials are not configured.")

        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(self._timeout),
            ) as client:
                token_resp = await client.post(
                    _GOOGLE_TOKEN_URL,
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "code": code,
                        "code_verifier": state_record.code_verifier,
                        "grant_type": "authorization_code",
                        "redirect_uri": self._redirect_uri,
                    },
                )
        except httpx.TimeoutException as exc:
            raise OAuthFlowError("OAuth token exchange with Google timed out.") from exc
        except httpx.HTTPError as exc:
            raise OAuthFlowError(
                f"OAuth token exchange failed: {type(exc).__name__}"
            ) from exc

        if token_resp.status_code != 200:
            raise OAuthFlowError(
                f"Google OAuth token endpoint rejected authorization code (HTTP {token_resp.status_code})."
            )

        try:
            token_data = token_resp.json()
        except ValueError as exc:
            raise OAuthFlowError("Google OAuth token response was not valid JSON.") from exc

        access_token = str(token_data.get("access_token") or "")
        refresh_token = str(token_data.get("refresh_token") or "")
        granted_scope = str(token_data.get("scope") or GMAIL_READONLY_SCOPE)
        expires_in = int(token_data.get("expires_in") or 3600)

        if not access_token:
            raise OAuthFlowError("Google OAuth response did not include an access token.")
        if GMAIL_READONLY_SCOPE not in granted_scope.split():
            raise OAuthFlowError("Granted OAuth scopes did not include required gmail.readonly scope.")

        # Fetch mailbox email address for clear user UI visibility
        account_email = await self._fetch_profile_email(access_token)

        existing = await self._repo.get_tokens(state_record.connection_id)
        if not refresh_token and existing is not None:
            encrypted_refresh = existing.encrypted_refresh_token
        elif refresh_token:
            encrypted_refresh = self._vault.encrypt(refresh_token)
        else:
            encrypted_refresh = ""

        encrypted_access = self._vault.encrypt(access_token)
        expires_at_epoch = int(time.time()) + max(60, expires_in)

        await self._repo.save_tokens(
            EncryptedGmailTokenRecord(
                connection_id=state_record.connection_id,
                account_email=account_email,
                scope=GMAIL_READONLY_SCOPE,
                encrypted_refresh_token=encrypted_refresh,
                encrypted_access_token=encrypted_access,
                expires_at_epoch=expires_at_epoch,
                updated_at=datetime.now(timezone.utc).isoformat(),
            )
        )
        logger.info("gmail_oauth_connected", extra={"event": "gmail_oauth_connected"})
        return await self.get_status(state_record.connection_id)

    async def get_valid_access_token(self, connection_id: str = "default") -> str:
        """Return a valid access token, refreshing securely via encrypted refresh token if expired."""
        record = await self._repo.get_tokens(connection_id)
        if record is None:
            raise OAuthFlowError("Gmail is not connected. Connect Gmail first.")

        now_epoch = int(time.time())
        if record.expires_at_epoch > (now_epoch + 60) and record.encrypted_access_token:
            return self._vault.decrypt(record.encrypted_access_token)

        if not record.encrypted_refresh_token:
            raise OAuthFlowError("Gmail access token expired and no refresh token is stored. Please reconnect Gmail.")

        if not self.is_configured:
            raise OAuthConfigurationError("Gmail OAuth credentials are not configured for token refresh.")

        refresh_token = self._vault.decrypt(record.encrypted_refresh_token)
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(self._timeout),
            ) as client:
                resp = await client.post(
                    _GOOGLE_TOKEN_URL,
                    data={
                        "client_id": self._client_id,
                        "client_secret": self._client_secret,
                        "refresh_token": refresh_token,
                        "grant_type": "refresh_token",
                    },
                )
        except httpx.TimeoutException as exc:
            raise OAuthFlowError("Gmail token refresh timed out.") from exc
        except httpx.HTTPError as exc:
            raise OAuthFlowError(f"Gmail token refresh failed: {type(exc).__name__}") from exc

        if resp.status_code != 200:
            raise OAuthFlowError(
                f"Gmail token refresh was rejected (HTTP {resp.status_code}). Please reconnect Gmail."
            )

        try:
            data = resp.json()
            new_access = str(data.get("access_token") or "")
            expires_in = int(data.get("expires_in") or 3600)
        except (ValueError, TypeError) as exc:
            raise OAuthFlowError("Invalid token refresh response from Google.") from exc

        if not new_access:
            raise OAuthFlowError("Token refresh response omitted access_token.")

        await self._repo.save_tokens(
            EncryptedGmailTokenRecord(
                connection_id=record.connection_id,
                account_email=record.account_email,
                scope=record.scope,
                encrypted_refresh_token=record.encrypted_refresh_token,
                encrypted_access_token=self._vault.encrypt(new_access),
                expires_at_epoch=int(time.time()) + max(60, expires_in),
                updated_at=datetime.now(timezone.utc).isoformat(),
            )
        )
        return new_access

    async def disconnect(self, connection_id: str = "default") -> tuple[bool, bool]:
        """Revoke token at Google (best-effort) and permanently delete stored encrypted tokens."""
        record = await self._repo.get_tokens(connection_id)
        revoked_remotely = False

        if record is not None:
            token_to_revoke = ""
            try:
                if record.encrypted_refresh_token:
                    token_to_revoke = self._vault.decrypt(record.encrypted_refresh_token)
                elif record.encrypted_access_token:
                    token_to_revoke = self._vault.decrypt(record.encrypted_access_token)
            except OAuthFlowError:
                token_to_revoke = ""

            if token_to_revoke:
                try:
                    async with httpx.AsyncClient(
                        transport=self._transport,
                        timeout=httpx.Timeout(self._timeout),
                    ) as client:
                        resp = await client.post(_GOOGLE_REVOKE_URL, params={"token": token_to_revoke})
                        revoked_remotely = resp.status_code == 200
                except httpx.HTTPError:
                    revoked_remotely = False

        deleted_rows = await self._repo.delete_tokens(connection_id)
        logger.info("gmail_oauth_disconnected", extra={"event": "gmail_oauth_disconnected"})
        return deleted_rows > 0 or record is not None, revoked_remotely

    async def _fetch_profile_email(self, access_token: str) -> str | None:
        try:
            async with httpx.AsyncClient(
                transport=self._transport,
                timeout=httpx.Timeout(self._timeout),
            ) as client:
                resp = await client.get(
                    _GOOGLE_PROFILE_URL,
                    headers={"Authorization": f"Bearer {access_token}"},
                )
            if resp.status_code == 200:
                data = resp.json()
                email_addr = data.get("emailAddress")
                return str(email_addr) if email_addr else None
        except (httpx.HTTPError, ValueError):
            return None
        return None
