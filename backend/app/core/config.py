"""Application configuration loaded from environment variables and .env."""

from functools import lru_cache
import ipaddress
import re
from typing import Literal
from urllib.parse import urlsplit

from cryptography.fernet import Fernet
from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from app.opportunity_intel.user_content_hosts import DEFAULT_USER_CONTENT_HOSTING_RULES

_PLACEHOLDER_OR_DEV_MARKERS = (
    "<replace",
    "replace_with",
    "replace-with",
    "changeme",
    "placeholder",
    "your_",
    "your-",
    "dummy",
    "sample",
    "default",
    "secret-stage",
    "tok-alpha",
    "tok-beta",
    "dev-token",
    "test-token",
    "local-dev",
    "inksentry-dev",
    "password",
    "admin123",
)


def _looks_like_placeholder_or_dev_secret(value: str) -> bool:
    """Return True if a credential matches common placeholder, sample, or low-entropy patterns."""
    cleaned = value.strip()
    if not cleaned:
        return True
    lower = cleaned.lower()
    if any(marker in lower for marker in _PLACEHOLDER_OR_DEV_MARKERS):
        return True
    if len(set(cleaned)) < 6:
        return True
    return False


_EXT_ID_RE = re.compile(r"^[a-p]{32}$")


def _validate_production_cors_origin(origin: str) -> None:
    """Ensure each production CORS origin is an explicit non-wildcard HTTPS or extension origin."""
    lower = origin.lower()
    if "*" in origin or lower == "null":
        raise ValueError("Wildcard '*' and 'null' CORS origins are forbidden in production.")
    parsed = urlsplit(origin)
    if parsed.scheme not in {"https", "chrome-extension"}:
        raise ValueError("Production CORS origins must use https:// or chrome-extension://.")
    if not parsed.netloc or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Production CORS origins must include a valid host without credentials.")
    if parsed.scheme == "chrome-extension" and not _EXT_ID_RE.match(parsed.hostname):
        raise ValueError(
            "Production chrome-extension:// CORS origins must specify a valid 32-character extension ID."
        )
    if parsed.path not in {"", "/"} or parsed.query or parsed.fragment:
        raise ValueError("Production CORS origins must not include paths, query parameters, or fragments.")


class Settings(BaseSettings):
    """Typed runtime settings for the inkSentry modular monolith."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        env_prefix="INKSENTRY_",
        case_sensitive=False,
        extra="ignore",
        hide_input_in_errors=True,
    )

    env: Literal["development", "test", "production"] = "development"
    app_name: str = "inksentry-api"
    app_version: str = "1.0.0"
    log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = "INFO"

    host: str = "127.0.0.1"
    port: int = Field(default=8000, ge=1, le=65535)

    # Comma-separated origins allowed by CORS (never '*' in production)
    cors_origins: str = "http://localhost:5173"

    # Request, auth, and rate-limiting guards
    max_request_bytes: int = Field(default=131_072, ge=1024, le=1_048_576)
    max_document_bytes: int = Field(default=5_242_880, ge=1024, le=20_971_520)
    max_pdf_pages: int = Field(default=15, ge=1, le=100)
    rate_limit_per_minute: int = Field(default=30, ge=1, le=1000)
    rate_limit_max_tracked_ips: int = Field(default=10_000, ge=100, le=500_000)
    failed_auth_limit_per_minute: int = Field(default=10, ge=1, le=200)
    trusted_proxy_ips: str = ""
    require_api_auth: bool = False
    allow_legacy_static_tokens: bool = False
    token_hash_pepper: SecretStr | None = None
    api_auth_tokens: SecretStr | None = None

    # Retention & short-TTL caching
    scan_metadata_retention_days: int = Field(default=30, ge=1, le=365)
    threat_cache_ttl_seconds: int = Field(default=900, ge=60, le=86_400)
    threat_cache_positive_ttl_seconds: int = Field(default=1800, ge=60, le=86_400)
    threat_cache_negative_ttl_seconds: int = Field(default=300, ge=30, le=86_400)

    # DNS, RDAP, Threat-Intel & AI bounded timeouts
    dns_timeout_seconds: float = Field(default=3.0, gt=0.1, le=15.0)
    rdap_enabled: bool = True
    rdap_timeout_seconds: float = Field(default=4.0, gt=0.1, le=15.0)
    threat_intel_timeout_seconds: float = Field(default=4.0, gt=0.1, le=15.0)
    ai_timeout_seconds: float = Field(default=6.0, gt=0.2, le=30.0)
    ai_budget_seconds: float = Field(default=4.0, gt=0, le=10)

    # SSRF guard controls matching docs/SECURITY_AND_PRIVACY.md
    ssrf_max_redirects: int = Field(default=5, ge=0, le=10)
    ssrf_connect_timeout_seconds: float = Field(default=3.0, gt=0.1, le=30.0)
    ssrf_read_timeout_seconds: float = Field(default=4.0, gt=0.1, le=30.0)
    ssrf_total_timeout_seconds: float = Field(default=12.0, gt=0.5, le=60.0)
    ssrf_max_response_bytes: int = Field(default=65_536, ge=1024, le=524_288)

    # Local SQLite metadata & cache path (never stores raw user bodies)
    sqlite_path: str = "./inksentry_meta.db"

    # Document ingestion, OCR & live research controls
    max_image_pixels: int = Field(default=20_000_000, ge=100_000, le=100_000_000)
    max_image_dimension: int = Field(default=6000, ge=256, le=20_000)
    ocr_provider: Literal["none", "tesseract", "cloud_vision"] = "none"
    ocr_api_key: SecretStr | None = None
    ocr_timeout_seconds: float = Field(default=8.0, gt=0.5, le=30.0)
    ocr_page_limit: int = Field(default=5, ge=1, le=15)

    research_provider: Literal["none", "tavily", "brave"] = "none"
    research_api_key: SecretStr | None = None
    research_max_queries: int = Field(default=4, ge=1, le=10)
    research_max_results_per_query: int = Field(default=4, ge=1, le=10)
    research_timeout_seconds: float = Field(default=5.0, gt=0.5, le=20.0)
    research_concurrency: int = Field(default=2, ge=1, le=4)
    research_cache_ttl_seconds: int = Field(default=1800, ge=60, le=86_400)

    # External Threat-Intel & AI provider keys (kept empty unless configured)
    ai_provider: Literal["none", "openai", "gemini", "anthropic"] = "none"
    ai_api_key: SecretStr | None = None
    ai_model: str | None = None
    ai_semantic_v2: bool = False
    user_content_hosting_rules: str = ",".join(DEFAULT_USER_CONTENT_HOSTING_RULES)
    webrisk_api_key: SecretStr | None = None
    urlhaus_auth_key: SecretStr | None = None
    threatfox_auth_key: SecretStr | None = None
    phishtank_api_key: SecretStr | None = None
    threat_intel_circuit_failure_threshold: int = Field(default=3, ge=1, le=20)
    threat_intel_circuit_reset_seconds: float = Field(default=60.0, ge=5.0, le=600.0)

    # Stage 4 Gmail OAuth 2.0 (read-only) & token encryption
    gmail_client_id: str | None = None
    gmail_client_secret: SecretStr | None = None
    gmail_redirect_uri: str = "http://127.0.0.1:8000/api/v1/integrations/gmail/callback"
    gmail_token_encryption_key: SecretStr | None = None
    gmail_oauth_timeout_seconds: float = Field(default=8.0, gt=0.2, le=30.0)

    @field_validator("cors_origins")
    @classmethod
    def _validate_cors_origins(cls, value: str) -> str:
        origins = [item.strip() for item in value.split(",") if item.strip()]
        return ",".join(origins)

    @field_validator("trusted_proxy_ips")
    @classmethod
    def _validate_trusted_proxies(cls, value: str) -> str:
        entries = [item.strip() for item in value.split(",") if item.strip()]
        for entry in entries:
            try:
                ipaddress.ip_network(entry, strict=False)
            except ValueError as exc:
                raise ValueError(f"Invalid IP or CIDR in INKSENTRY_TRUSTED_PROXY_IPS: '{entry}'.") from exc
        return ",".join(entries)

    @model_validator(mode="after")
    def _validate_production_security(self) -> "Settings":
        pepper = self.parsed_token_hash_pepper
        has_legacy_tokens = self.legacy_static_tokens_enabled and bool(self.parsed_auth_tokens)

        if self.require_api_auth and not pepper and not has_legacy_tokens:
            raise ValueError(
                "API authentication is enabled (INKSENTRY_REQUIRE_API_AUTH=true), "
                "but neither INKSENTRY_TOKEN_HASH_PEPPER nor valid legacy API tokens are configured."
            )

        if self.env != "production":
            return self

        # 1. Production authentication requirements:
        #    - Hosted tester-token mode (default): mandatory strong HMAC pepper (>= 24 chars, non-placeholder)
        #    - Legacy CSV fallback: disabled by default; requires explicit flag + strong tokens
        if not self.auth_enforced:
            raise ValueError("API authentication cannot be disabled in production.")

        if not self.allow_legacy_static_tokens:
            if not pepper or len(pepper) < 24 or _looks_like_placeholder_or_dev_secret(pepper):
                raise ValueError(
                    "Production startup requires a strong non-placeholder INKSENTRY_TOKEN_HASH_PEPPER (>= 24 chars)."
                )
        else:
            tokens = self.parsed_auth_tokens
            if not tokens:
                raise ValueError(
                    "INKSENTRY_ALLOW_LEGACY_STATIC_TOKENS=true requires valid INKSENTRY_API_AUTH_TOKENS in production."
                )
            for idx, token in enumerate(tokens, start=1):
                if len(token) < 24 or _looks_like_placeholder_or_dev_secret(token):
                    raise ValueError(
                        f"Production API authentication token #{idx} is too weak (<24 chars) or uses a placeholder/development value."
                    )
            if pepper and (len(pepper) < 24 or _looks_like_placeholder_or_dev_secret(pepper)):
                raise ValueError(
                    "Production INKSENTRY_TOKEN_HASH_PEPPER is too weak (<24 chars) or uses a placeholder/development value."
                )

        # 2. CORS allowlist and persistent SQLite path checks
        if not self.sqlite_path.strip() or self.sqlite_path.strip() == ":memory:":
            raise ValueError(
                "Production startup requires a persistent file-backed INKSENTRY_SQLITE_PATH (':memory:' is forbidden)."
            )

        origins = self.cors_origin_list
        if not origins:
            raise ValueError("Production startup requires at least one explicit CORS origin (INKSENTRY_CORS_ORIGINS).")
        for origin in origins:
            _validate_production_cors_origin(origin)

        # 3. Validate Gmail OAuth HTTPS, completeness, and optional provider credentials
        gmail_id = (self.gmail_client_id or "").strip()
        gmail_secret = self.gmail_client_secret.get_secret_value().strip() if self.gmail_client_secret else ""
        gmail_key = (
            self.gmail_token_encryption_key.get_secret_value().strip()
            if self.gmail_token_encryption_key
            else ""
        )
        gmail_configured = bool(gmail_id or gmail_secret)

        parsed_redirect = urlsplit(self.gmail_redirect_uri.strip())
        if parsed_redirect.scheme not in {"http", "https"} or not parsed_redirect.hostname:
            raise ValueError("Production gmail_redirect_uri must be a valid HTTP(S) URL.")
        if parsed_redirect.scheme == "http" and (
            gmail_configured or parsed_redirect.hostname not in {"127.0.0.1", "localhost"}
        ):
            raise ValueError("Production gmail_redirect_uri must use HTTPS for remote or active OAuth configurations.")

        if gmail_configured:
            if not (gmail_id and gmail_secret and gmail_key):
                raise ValueError(
                    "Incomplete Gmail OAuth configuration in production: client ID, client secret, and token encryption key are all required."
                )
            if _looks_like_placeholder_or_dev_secret(gmail_id) or len(gmail_secret) < 12 or _looks_like_placeholder_or_dev_secret(gmail_secret):
                raise ValueError("Production Gmail OAuth credentials cannot use placeholder or development values.")

        if gmail_key:
            if _looks_like_placeholder_or_dev_secret(gmail_key):
                raise ValueError("Production Gmail token encryption key cannot use a placeholder or weak value.")
            try:
                Fernet(gmail_key.encode("ascii"))
            except (ValueError, UnicodeEncodeError) as exc:
                raise ValueError("Production Gmail token encryption key must be a valid Fernet key.") from exc

        if self.ai_provider != "none":
            ai_key = self.ai_api_key.get_secret_value().strip() if self.ai_api_key else ""
            if len(ai_key) < 12 or _looks_like_placeholder_or_dev_secret(ai_key):
                raise ValueError(
                    "Production AI extraction requires a valid non-placeholder INKSENTRY_AI_API_KEY."
                )

        if self.ocr_provider == "cloud_vision":
            ocr_key = self.ocr_api_key.get_secret_value().strip() if self.ocr_api_key else ""
            if len(ocr_key) < 12 or _looks_like_placeholder_or_dev_secret(ocr_key):
                raise ValueError(
                    "Production Cloud Vision OCR requires a valid non-placeholder INKSENTRY_OCR_API_KEY."
                )

        if self.research_provider != "none":
            res_key = self.research_api_key.get_secret_value().strip() if self.research_api_key else ""
            if len(res_key) < 12 or _looks_like_placeholder_or_dev_secret(res_key):
                raise ValueError(
                    "Production live research requires a valid non-placeholder INKSENTRY_RESEARCH_API_KEY."
                )

        for field_name, secret_obj in (
            ("INKSENTRY_WEBRISK_API_KEY", self.webrisk_api_key),
            ("INKSENTRY_URLHAUS_AUTH_KEY", self.urlhaus_auth_key),
            ("INKSENTRY_THREATFOX_AUTH_KEY", self.threatfox_auth_key),
            ("INKSENTRY_PHISHTANK_API_KEY", self.phishtank_api_key),
            ("INKSENTRY_AI_API_KEY", self.ai_api_key),
            ("INKSENTRY_OCR_API_KEY", self.ocr_api_key),
            ("INKSENTRY_RESEARCH_API_KEY", self.research_api_key),
        ):
            if secret_obj is not None:
                val = secret_obj.get_secret_value().strip()
                if val and (len(val) < 12 or _looks_like_placeholder_or_dev_secret(val)):
                    raise ValueError(
                        f"Production credential {field_name} is too short or uses a placeholder/development value."
                    )

        return self

    @property
    def cors_origin_list(self) -> list[str]:
        """Return parsed CORS allowlist origins."""
        if not self.cors_origins:
            return []
        return [item.strip() for item in self.cors_origins.split(",") if item.strip()]

    @property
    def parsed_user_content_hosting_rules(self) -> tuple[str, ...]:
        """Return normalized user-content host/path rules."""
        return tuple(
            rule.strip().lower()
            for rule in self.user_content_hosting_rules.split(",")
            if rule.strip()
        )

    @property
    def parsed_auth_tokens(self) -> tuple[str, ...]:
        """Return configured non-empty API bearer/client tokens."""
        if self.api_auth_tokens is None:
            return ()
        raw = self.api_auth_tokens.get_secret_value()
        return tuple(tok.strip() for tok in raw.split(",") if tok.strip())

    @property
    def parsed_token_hash_pepper(self) -> str:
        """Return configured HMAC-SHA256 pepper for beta tester tokens, or empty string."""
        if self.token_hash_pepper is None:
            return ""
        return self.token_hash_pepper.get_secret_value().strip()

    @property
    def legacy_static_tokens_enabled(self) -> bool:
        """Legacy CSV tokens are disabled by default in production unless explicitly opted in."""
        if self.env == "production":
            return bool(self.allow_legacy_static_tokens)
        if "allow_legacy_static_tokens" in self.model_fields_set:
            return bool(self.allow_legacy_static_tokens)
        return bool(self.parsed_auth_tokens)

    @property
    def parsed_trusted_proxy_networks(
        self,
    ) -> tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]:
        """Return parsed trusted reverse-proxy IP networks for forwarded-header evaluation."""
        if not self.trusted_proxy_ips:
            return ()
        return tuple(
            ipaddress.ip_network(item.strip(), strict=False)
            for item in self.trusted_proxy_ips.split(",")
            if item.strip()
        )

    @property
    def auth_enforced(self) -> bool:
        """Authentication is mandatory in production or whenever explicitly enabled."""
        return self.require_api_auth or self.env == "production"


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
