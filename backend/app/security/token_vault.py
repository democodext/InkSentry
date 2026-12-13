"""Authenticated encryption-at-rest helper for OAuth tokens using Fernet (AES-128-CBC + HMAC-SHA256)."""

from __future__ import annotations

from cryptography.fernet import Fernet, InvalidToken

from app.core.exceptions import OAuthConfigurationError, OAuthFlowError


class TokenVault:
    """Encrypts and decrypts OAuth refresh/access tokens before SQLite persistence."""

    def __init__(self, fernet_key: str | None, *, allow_ephemeral: bool = False) -> None:
        cleaned = fernet_key.strip() if fernet_key else ""
        if not cleaned:
            if not allow_ephemeral:
                raise OAuthConfigurationError(
                    "INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY must be configured to encrypt OAuth tokens at rest."
                )
            self._fernet = Fernet(Fernet.generate_key())
            self._is_ephemeral = True
        else:
            try:
                self._fernet = Fernet(cleaned.encode("ascii"))
            except (ValueError, UnicodeEncodeError) as exc:
                raise OAuthConfigurationError(
                    "Invalid INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY; expected a valid 32-byte URL-safe base64 Fernet key."
                ) from exc
            self._is_ephemeral = False

    @property
    def is_ephemeral(self) -> bool:
        """Whether an ephemeral in-memory dev key is in use."""
        return self._is_ephemeral

    def encrypt(self, plaintext: str) -> str:
        """Encrypt token string to ASCII ciphertext."""
        if not plaintext:
            return ""
        return self._fernet.encrypt(plaintext.encode("utf-8")).decode("ascii")

    def decrypt(self, ciphertext: str) -> str:
        """Decrypt token string; raises OAuthFlowError if key rotated or ciphertext tampered."""
        if not ciphertext:
            return ""
        try:
            return self._fernet.decrypt(ciphertext.encode("ascii")).decode("utf-8")
        except InvalidToken as exc:
            raise OAuthFlowError(
                "Stored OAuth token could not be decrypted. Please reconnect Gmail."
            ) from exc
