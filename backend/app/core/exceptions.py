"""Centralized domain and security exception hierarchy for inkSentry."""

from __future__ import annotations

from typing import Any


class InkSentryError(Exception):
    """Base exception carrying a safe, client-facing error code and HTTP status."""

    status_code: int = 500
    error_code: str = "INTERNAL_ERROR"

    def __init__(
        self,
        message: str,
        *,
        error_code: str | None = None,
        status_code: int | None = None,
        details: list[dict[str, Any]] | None = None,
        headers: dict[str, str] | None = None,
    ) -> None:
        super().__init__(message)
        self.message = message
        if error_code is not None:
            self.error_code = error_code
        if status_code is not None:
            self.status_code = status_code
        self.details = details or []
        self.headers = headers or {}


class InputValidationError(InkSentryError):
    """Raised when user input violates format or domain validation rules."""

    status_code = 422
    error_code = "VALIDATION_ERROR"


class PayloadTooLargeError(InkSentryError):
    """Raised when the HTTP payload exceeds configured byte limits."""

    status_code = 413
    error_code = "PAYLOAD_TOO_LARGE"


class RateLimitExceededError(InkSentryError):
    """Raised when a client exceeds the configured request rate limit."""

    status_code = 429
    error_code = "RATE_LIMIT_EXCEEDED"


class UnsafeUrlError(InkSentryError):
    """Raised when a URL fails scheme, syntax, or normalization safety checks."""

    status_code = 422
    error_code = "UNSAFE_URL"


class SSRFBlockedError(InkSentryError):
    """Raised when a URL resolves to or targets a blocked private/internal IP."""

    status_code = 422
    error_code = "SSRF_BLOCKED"


class RedirectLimitExceededError(InkSentryError):
    """Raised when outbound redirect hopping exceeds the allowed maximum."""

    status_code = 422
    error_code = "REDIRECT_LIMIT_EXCEEDED"


class RedirectLoopError(InkSentryError):
    """Raised when an outbound redirect chain loops back to a previously visited URL."""

    status_code = 422
    error_code = "REDIRECT_LOOP_DETECTED"


class ResponseSizeExceededError(InkSentryError):
    """Raised when an inspected remote response exceeds the allowed byte cap."""

    status_code = 422
    error_code = "RESPONSE_SIZE_EXCEEDED"


class UnsupportedContentTypeError(InkSentryError):
    """Raised when an inspected remote resource returns a disallowed MIME type."""

    status_code = 422
    error_code = "UNSUPPORTED_CONTENT_TYPE"


class AuthenticationError(InkSentryError):
    """Raised when a client request lacks valid API authentication."""

    status_code = 401
    error_code = "UNAUTHORIZED"


class AuthorizationError(InkSentryError):
    """Raised when an authenticated caller is not permitted to access a resource."""

    status_code = 403
    error_code = "FORBIDDEN"


class ConsentRequiredError(InkSentryError):
    """Raised when user consent metadata is missing or explicitly denied."""

    status_code = 403
    error_code = "CONSENT_REQUIRED"


class OAuthConfigurationError(InkSentryError):
    """Raised when Gmail OAuth credentials or encryption keys are not configured."""

    status_code = 503
    error_code = "OAUTH_NOT_CONFIGURED"


class OAuthFlowError(InkSentryError):
    """Raised when OAuth state validation, callback exchange, or token refresh fails."""

    status_code = 400
    error_code = "OAUTH_FLOW_ERROR"


class DocumentValidationError(InkSentryError):
    """Raised when an uploaded document is encrypted, corrupted, oversized, or unsupported."""

    status_code = 422
    error_code = "DOCUMENT_VALIDATION_ERROR"


class UpstreamTimeoutError(InkSentryError):
    """Raised when a guarded outbound connection or read times out."""

    status_code = 504
    error_code = "UPSTREAM_TIMEOUT"


class DatabaseUnavailableError(InkSentryError):
    """Raised when the local metadata store cannot be initialized or queried."""

    status_code = 503
    error_code = "DEPENDENCY_UNAVAILABLE"
