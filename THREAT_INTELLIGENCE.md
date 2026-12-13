# inkSentry Threat Intelligence Activation Guide

This document covers the existing URL threat-intelligence subsystem (`GoogleWebRiskAdapter`, `UrlhausAdapter`, `ThreatIntelService`, `SqliteThreatCacheRepository`, and `SharedUrlScanPipeline`), its safety guarantees, verified provider terms, and beta activation steps.

> [!NOTE]
> **Current Local/Repo Status:** Both `GoogleWebRiskAdapter` and `UrlhausAdapter` remain **unconfigured** (`INKSENTRY_WEBRISK_API_KEY` and `INKSENTRY_URLHAUS_AUTH_KEY` empty) until real credentials are supplied in the target environment. All adapter behaviors below are verified using deterministic mocked HTTP transports (`backend/tests/test_threat_intel_service.py`); live external API calls have **not** been executed without real keys.

---

## 1. Provider Overview & Verified Tier Terms

| Provider | Adapter & Endpoint | Auth Variable & Transport | Verified Free / Paid Terms |
|---|---|---|---|
| **Google Web Risk Lookup API (`uris:search`)** | `webrisk_adapter.py`<br>`https://webrisk.googleapis.com/v1/uris:search`<br>(checks `MALWARE`, `SOCIAL_ENGINEERING`, `UNWANTED_SOFTWARE`) | `INKSENTRY_WEBRISK_API_KEY`<br>Sent via `X-Goog-Api-Key` header (never in URL query parameters) | Google Cloud documentation lists up to **100,000 calls/month free** per account (`$0.00`), and **$0.50 per 1,000 calls** beyond 100,000/month. Requires a Google Cloud project with Web Risk API enabled. |
| **abuse.ch URLhaus API v1** | `urlhaus_adapter.py`<br>`https://urlhaus-api.abuse.ch/v1/url/` | `INKSENTRY_URLHAUS_AUTH_KEY`<br>Sent via `Auth-Key` HTTP header | Free **Auth-Key** from `https://auth.abuse.ch/` under abuse.ch **Fair Use Principles** for individual security researchers and non-profit use. Commercial / high-volume operational deployments may require a commercial subscription per abuse.ch policy. |

---

## 2. Environment Configuration

Set inside `backend/.env` on the host (never in source control or `extension/`):

```dotenv
# Enable either or both providers (12+ chars, non-placeholder in INKSENTRY_ENV=production)
INKSENTRY_WEBRISK_API_KEY=
INKSENTRY_URLHAUS_AUTH_KEY=

# Bounded lookup & cache policy
INKSENTRY_THREAT_INTEL_TIMEOUT_SECONDS=4.0
INKSENTRY_THREAT_CACHE_POSITIVE_TTL_SECONDS=1800
INKSENTRY_THREAT_CACHE_NEGATIVE_TTL_SECONDS=300
```

Startup validation (`backend/app/core/config.py`):
- In `INKSENTRY_ENV=production`, non-empty provider keys that are shorter than `12` characters or match placeholder/dev patterns fail startup immediately without echoing key material.
- Empty values cleanly leave providers disabled (`ThreatIntelHealthDTO.mode == "disabled"` on `GET /api/v1/health`).

---

## 3. Reliability, Caching & Verdict Safety Guarantees

- **Failure Isolation & No Error Caching:** HTTP `401`/`403` (`auth_failed`), `429` (`rate_limited`), `5xx`, timeouts (`timeout`), non-JSON payloads (`invalid_json`), malformed `200` objects (`malformed_response`), and URLhaus `invalid_url` responses return `status="error"` and are **never** written to `threat_cache` as clean results.
- **Partitioned SHA-256 Caching:** Valid verdicts are cached in SQLite (`threat_cache`) keyed by `SHA-256("ti:{provider_name}:{normalized_url}")`. Positive matches cache for `1800s` (default) and negative (`clean`) matches cache for `300s`. If one provider succeeds and the other errors, only the succeeding provider's verdict is cached.
- **Provider Disagreement & Correlation Deduplication:**
  - If one configured provider flags a URL (`malicious`) and another returns `clean`, `KNOWN MALICIOUS` is preserved and `confidence_limitations` explicitly notes the disagreement (`"Threat-intelligence providers disagreed..."`).
  - If multiple providers flag the same URL, `TI_MALICIOUS_MATCH` entries share `correlation_group="threat_intel_reputation"` so `RiskPolicyEngine` never double-counts correlated hits while keeping all provider match strings in `UrlScanDTO.threat_intel_hits`.
- **Missing TI Never Claims Safety:**
  - When no providers are configured, `checks_not_performed` reports `threat_intelligence (unconfigured)`.
  - When all configured providers fail/timeout, `SharedUrlScanPipeline` sets `critical_failed=True` (`UNABLE TO VERIFY` unless higher-severity signals exist).
  - When one of two configured providers fails (`PARTIAL`), `checks_not_performed` explicitly lists the failed provider (`threat_intelligence (<provider> failed/unavailable)`).
  - Clean matches always include the non-guarantee disclaimer (`"absence of a match never proves a URL is safe"`).

---

## 4. Beta Activation Steps (When Approved)

1. Obtain an API key from Google Cloud Web Risk (`uris:search`) and/or a free Auth-Key from `https://auth.abuse.ch/` (verify commercial vs non-commercial terms for your beta usage).
2. Add the key(s) to the server's `backend/.env` (`chmod 600`) and restart Uvicorn (`--workers 1`).
3. Confirm `GET /api/v1/health` shows `components.threat_intel.mode == "enabled"` and `configured_providers >= 1`.
4. Run a smoke test against a known benign URL (e.g., `https://example.org`) and an approved safe test fixture (never visit live malware payloads in a browser).
5. Confirm `GET /api/v1/health` and scan reports reflect `threat_intelligence` in `checks_performed` and no `401`/`403`/`429` errors appear in `confidence_limitations`.

---

## 5. Known Limitations

1. **No Live Provider Verification Yet:** Neither Google Web Risk nor URLhaus has been tested against live upstream endpoints because no real API keys exist in this environment.
2. **Per-Key Quota & Commercial Terms:** Exceeding Google Web Risk's `100,000 calls/month` free tier incurs `$0.50 / 1,000 calls` billing; URLhaus free keys are restricted to non-commercial Fair Use.
3. **No Automated Circuit Breaker / Backoff:** Repeated upstream `429` or outage responses fail open to `error` (`UNABLE TO VERIFY` / `PARTIAL`) per scan with bounded `4.0s` timeouts, without a stateful backoff circuit breaker.
