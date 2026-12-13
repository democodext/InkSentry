"""API authentication boundary for inkSentry ingestion and scan endpoints.

CORS is NOT authentication. Hosted beta / production deployments authenticate
unique per-tester tokens hashed with HMAC-SHA256 in SQLite (`beta_tester_tokens`),
with optional explicit fallback to static CSV tokens in dev/CI.
"""

from __future__ import annotations

import hmac
from dataclasses import dataclass

from fastapi import Header, Request

from app.api.middleware import SlidingWindowIpLimiter, resolve_client_ip
from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, RateLimitExceededError
from app.storage.repositories import SqliteBetaTokenRepository

_GENERIC_AUTH_ERROR_MSG = "Authentication credentials are missing, invalid, or expired."


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Authenticated caller context attached to protected endpoints."""

    authenticated: bool
    auth_scheme: str
    subject: str


def _extract_token(authorization: str | None, x_inksentry_token: str | None) -> str | None:
    if authorization:
        parts = authorization.strip().split(" ", 1)
        if len(parts) == 2 and parts[0].lower() == "bearer" and parts[1].strip():
            return parts[1].strip()
    if x_inksentry_token and x_inksentry_token.strip():
        return x_inksentry_token.strip()
    return None


async def require_client_auth(
    request: Request,
    authorization: str | None = Header(default=None),
    x_inksentry_token: str | None = Header(default=None, alias="X-InkSentry-Token"),
) -> AuthContext:
    """Validate per-tester HMAC token (or explicit legacy token) with failed-auth rate limiting."""
    settings: Settings = getattr(request.app.state, "settings", None) or get_settings()
    pepper = settings.parsed_token_hash_pepper
    legacy_enabled = settings.legacy_static_tokens_enabled
    legacy_tokens = settings.parsed_auth_tokens if legacy_enabled else ()

    if not settings.auth_enforced and not pepper and not legacy_tokens:
        return AuthContext(authenticated=False, auth_scheme="dev_open", subject="local-dev")

    client_ip = resolve_client_ip(request.scope, settings.parsed_trusted_proxy_networks)
    failed_limiter: SlidingWindowIpLimiter | None = getattr(
        request.app.state, "failed_auth_limiter", None
    )
    if failed_limiter is not None:
        retry_after = failed_limiter.retry_after_if_limited(client_ip)
        if retry_after is not None:
            raise RateLimitExceededError(
                "Too many failed authentication attempts. Please retry later.",
                headers={"Retry-After": str(retry_after)},
            )

    supplied = _extract_token(authorization, x_inksentry_token)
    if supplied is not None:
        if pepper:
            token_repo = SqliteBetaTokenRepository(settings.sqlite_path)
            record = await token_repo.verify_and_touch(raw_token=supplied, pepper=pepper)
            if record is not None:
                return AuthContext(
                    authenticated=True,
                    auth_scheme="tester_token",
                    subject=record.tester_id,
                )

        if legacy_enabled:
            for idx, expected in enumerate(legacy_tokens):
                if hmac.compare_digest(supplied.encode("utf-8"), expected.encode("utf-8")):
                    return AuthContext(
                        authenticated=True,
                        auth_scheme="bearer_token",
                        subject=f"client-{idx + 1}",
                    )

    if failed_limiter is not None:
        failed_limiter.record_hit(client_ip)
    raise AuthenticationError(_GENERIC_AUTH_ERROR_MSG)
