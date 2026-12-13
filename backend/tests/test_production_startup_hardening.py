"""Regression tests for Stage 5.1 Phase 1 & Phase 2 — Production Startup Security Hardening."""

from __future__ import annotations

from pathlib import Path

from cryptography.fernet import Fernet
from fastapi.testclient import TestClient
from pydantic import ValidationError
import pytest

from app.core.config import Settings
from app.main import create_app

_STRONG_PEPPER = "p3pp3r-9f8e7d6c5b4a3210fedcba987654"
_STRONG_PROD_TOKEN = "9f8e7d6c5b4a3210fedcba9876543210"
_VALID_EXT_ORIGIN = "chrome-extension://abcdefghijklmnopabcdefghijklmnop"


def test_production_startup_fails_immediately_without_pepper_or_explicit_legacy_tokens() -> None:
    with pytest.raises(ValidationError) as exc_empty:
        Settings(env="production", cors_origins=_VALID_EXT_ORIGIN)
    assert "token_hash_pepper" in str(exc_empty.value).lower()

    # Legacy CSV tokens alone do not satisfy default hosted production mode without explicit opt-in
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            api_auth_tokens=_STRONG_PROD_TOKEN,  # type: ignore[arg-type]
        )

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            allow_legacy_static_tokens=True,
            api_auth_tokens="   ,  ",  # type: ignore[arg-type]
        )

    # Even in development/test, explicitly enabling require_api_auth without pepper or tokens fails immediately
    with pytest.raises(ValidationError):
        Settings(env="development", require_api_auth=True, api_auth_tokens=None, token_hash_pepper=None)

    # Defense-in-depth inside create_app if unvalidated model_construct settings reach startup
    unvalidated = Settings.model_construct(
        env="production",
        require_api_auth=True,
        allow_legacy_static_tokens=False,
        token_hash_pepper=None,
        api_auth_tokens=None,
        cors_origins=_VALID_EXT_ORIGIN,
    )
    with pytest.raises(RuntimeError, match="Production startup aborted"):
        create_app(unvalidated)


@pytest.mark.parametrize(
    "bad_secret",
    [
        "<REPLACE_WITH_STRONG_RANDOM_HMAC_PEPPER>",
        "changeme-production-token-value",
        "dev-token-1234567890abcdef1234",
        "placeholder-secret-token-value-1234",
        "short-token",
        "aaaaaaaaaaaaaaaaaaaaaaaaaaaa",
    ],
)
def test_production_rejects_placeholder_weak_and_dev_secrets_without_leaking(
    bad_secret: str,
) -> None:
    with pytest.raises(ValidationError) as exc_pepper:
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=bad_secret,  # type: ignore[arg-type]
        )
    assert bad_secret not in str(exc_pepper.value)

    with pytest.raises(ValidationError) as exc_legacy:
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            allow_legacy_static_tokens=True,
            api_auth_tokens=bad_secret,  # type: ignore[arg-type]
        )
    assert bad_secret not in str(exc_legacy.value)


def test_production_rejects_placeholder_or_weak_integration_credentials_without_leaking_secrets() -> None:
    weak_secret = "placeholder-webrisk-secret-value"
    with pytest.raises(ValidationError) as exc_wr:
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            webrisk_api_key=weak_secret,  # type: ignore[arg-type]
        )
    assert weak_secret not in str(exc_wr.value)

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            ai_provider="openai",
            ai_api_key=None,
        )

    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            gmail_client_id="123456789012-realclient.apps.googleusercontent.com",
            gmail_client_secret="real-gmail-secret-value-1234",  # type: ignore[arg-type]
            gmail_redirect_uri="https://api.example.com/api/v1/integrations/gmail/callback",
            gmail_token_encryption_key=None,
        )

    bad_fernet = "not-a-valid-fernet-key-0123456789abcdef"
    with pytest.raises(ValidationError) as exc_fernet:
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            gmail_token_encryption_key=bad_fernet,  # type: ignore[arg-type]
        )
    assert bad_fernet not in str(exc_fernet.value)


@pytest.mark.parametrize(
    "bad_cors",
    [
        "*",
        "https://*.example.com",
        "null",
        "",
        "http://localhost:5173",
        "http://app.example.com",
        "https://app.example.com/subpath",
        "https://user:pass@app.example.com",
    ],
)
def test_production_validates_cors_origins_and_rejects_wildcards_and_insecure_http(
    bad_cors: str,
) -> None:
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=bad_cors,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
        )


def test_production_enforces_https_for_remote_and_active_gmail_oauth_redirect() -> None:
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            gmail_redirect_uri="http://remote.example.com/api/v1/integrations/gmail/callback",
        )

    # Active Gmail OAuth in production cannot use http:// even on localhost
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            gmail_client_id="123456789012-realclient.apps.googleusercontent.com",
            gmail_client_secret="real-gmail-secret-value-1234",  # type: ignore[arg-type]
            gmail_token_encryption_key=Fernet.generate_key().decode("ascii"),  # type: ignore[arg-type]
            gmail_redirect_uri="http://127.0.0.1:8000/api/v1/integrations/gmail/callback",
        )


def test_production_rejects_invalid_trusted_proxy_cidr() -> None:
    with pytest.raises(ValidationError):
        Settings(
            env="production",
            cors_origins=_VALID_EXT_ORIGIN,
            token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
            trusted_proxy_ips="not-an-ip-cidr",
        )


def test_valid_production_configuration_starts_cleanly_and_enforces_auth(tmp_path: Path) -> None:
    fernet_key = Fernet.generate_key().decode("ascii")
    settings = Settings(
        env="production",
        sqlite_path=str(tmp_path / "prod.db"),
        cors_origins=f"{_VALID_EXT_ORIGIN},https://app.example.com",
        token_hash_pepper=_STRONG_PEPPER,  # type: ignore[arg-type]
        trusted_proxy_ips="127.0.0.1,10.0.0.0/8",
        gmail_client_id="123456789012-realclient.apps.googleusercontent.com",
        gmail_client_secret="real-gmail-secret-value-1234",  # type: ignore[arg-type]
        gmail_redirect_uri="https://api.example.com/api/v1/integrations/gmail/callback",
        gmail_token_encryption_key=fernet_key,  # type: ignore[arg-type]
    )
    app = create_app(settings)
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200
        assert client.post("/api/v1/analyze/url", json={"url": "https://example.org"}).status_code == 401


def test_local_development_defaults_remain_preserved(tmp_path: Path) -> None:
    dev = Settings(env="development", sqlite_path=str(tmp_path / "dev.db"))
    assert dev.auth_enforced is False
    assert dev.cors_origin_list == ["http://localhost:5173"]
    assert dev.gmail_redirect_uri == "http://127.0.0.1:8000/api/v1/integrations/gmail/callback"
    app = create_app(dev)
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200
