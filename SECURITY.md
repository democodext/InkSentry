# inkSentry Security Architecture & Threat Model (`v1.0.0-beta.1`)

This document describes the security controls implemented in the inkSentry repository, residual risks, and how to report vulnerabilities.

---

## 1. Security Architecture Summary

inkSentry separates untrusted browser/user inputs from security policy evaluation across four defensive layers:

1. **Least-Privilege MV3 Extension (`extension/manifest.json`)**
   - Permissions: `activeTab`, `scripting`, `contextMenus`, `storage`, `sidePanel`, `tabs`.
   - `host_permissions` limited strictly to `http://127.0.0.1/*` and `http://localhost/*`.
   - `optional_host_permissions`: `https://*/*` (requested only on demand if `activeTab` injection fails).
   - Strict CSP: `"script-src 'self'; object-src 'self';"`.
   - Remote backend URLs **must** use `https://` (`normalizeBackendUrl` in `extension/src/utils/validation.ts`); plain `http://` is rejected for all non-loopback hosts.
   - Internal runtime message listeners validate `sender.id === chrome.runtime.id`.

2. **API Boundary & Middleware (`backend/app/api/`)**
   - **Per-Tester Authentication (`auth.py`, `cli_tokens.py`, `repositories.py`):** Invite-only beta deployments issue unique CSPRNG tokens (`inks_beta_...`) per opaque `tester_id`, stored in SQLite (`beta_tester_tokens`) strictly as HMAC-SHA256 digests using mandatory server-side `INKSENTRY_TOKEN_HASH_PEPPER` (never plaintext). Supports instant individual revocation, expiry, and rotation via `python -m app.cli_tokens`, plus generic `401` responses without leaking token existence/revocation/expiry. Legacy CSV tokens (`INKSENTRY_API_AUTH_TOKENS`) are disabled by default in production unless `INKSENTRY_ALLOW_LEGACY_STATIC_TOKENS=true` is explicitly set.
   - **Gmail Ownership Isolation (`gmail.py`):** Every Gmail OAuth endpoint (`/connect`, `/status`, `/disconnect`, `/messages`, `/analyze`) binds `connection_id` strictly to `auth.subject` (`tester_id`), preventing cross-tester mailbox access, overwrite, analysis, or disconnection.
   - **CORS (`main.py`, `config.py`):** `allow_credentials=False`, explicit method allowlist (`GET`, `POST`, `OPTIONS`), explicit origin allowlist (`INKSENTRY_CORS_ORIGINS`), rejecting `*`, `null`, paths, and plain `http://` in `production`.
   - **Request & Upload Size Limits (`middleware.py`, `analyze.py`):** Global request cap `131,072` bytes (`128 KB`), document upload cap `5,242,880` bytes (`5 MB`), PDF page cap `15` pages.
   - **Trusted Proxy & Dual Rate Limiting (`middleware.py`):** `X-Forwarded-For` is ignored unless the direct socket peer matches `INKSENTRY_TRUSTED_PROXY_IPS` (right-to-left untrusted hop resolution). Separate per-IP sliding-window limiters enforce general request budgets (`30/min`) and failed-authentication brute-force protection (`10/min`) without allowing attacker traffic to lock out legitimate testers by `tester_id`.
   - **Security Headers:** Every response (including `400`/`413`/`429`) sets `X-Content-Type-Options: nosniff`, `Cache-Control: no-store`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and `X-Correlation-ID`.

3. **SSRF & Outbound HTTP Guard (`backend/app/security/ssrf_guard.py`)**
   - Centralized inside `SafeHttpClient` and custom `_PinnedSSRFTransport`:
     - Only `http://` and `https://` schemes allowed; credentials in URLs rejected.
     - Rejects loopback (`127.0.0.0/8`, `::1`), RFC1918 private networks, link-local / cloud metadata (`169.254.169.254`, `metadata.google.internal`, `fd00:ec2::254`, IPv4-mapped IPv6 `::ffff:...`), multicast, and reserved IPs.
     - Pre-resolves DNS and pins the validated IP address at the socket/network backend layer (`_PinnedSSRFNetworkBackend`) to prevent DNS rebinding between validation and TCP/TLS connection while keeping TLS SNI/hostname verification intact.
     - Re-validates every HTTP redirect hop (maximum `5` redirects, loop detection).
     - Strict connect (`3s`), read (`4s`), total (`12s`) timeouts and streaming `64 KB` response body limit.
     - Enforces allowed content types (rejects executables/binaries).

4. **AI Prompt Defense, Deterministic Risk Policy & Token Encryption**
   - **Untrusted Input Isolation (`prompt_defense.py`):** Submitted email/web/PDF content is wrapped as untrusted data; AI adapters cannot invoke tools or override deterministic risk status.
   - **Deterministic Policy Engine (`backend/app/risk/policy.py`):** Evaluates deduplicated findings by `correlation_group` across 5 statuses (`KNOWN MALICIOUS`, `HIGH RISK / SUSPICIOUS`, `NEEDS VERIFICATION`, `UNABLE TO VERIFY`, `NO KNOWN THREAT DETECTED`). Never upgrades unverified claims to verified.
   - **OAuth Token Encryption (`backend/app/security/token_vault.py`):** Gmail OAuth tokens are encrypted at rest with Fernet (`cryptography`). `allow_ephemeral=False` in `production` requires explicit `INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY`. Refresh tokens are never sent to the extension.

---

## 2. Threat Model & Known Mitigations

| Threat | Mitigation in inkSentry | Residual Risk / Beta Note |
|---|---|---|
| **SSRF / Internal Network Probing** | `SafeHttpClient` + `_PinnedSSRFNetworkBackend` + redirect hop revalidation | Do not disable `_PinnedSSRFTransport` or bypass `SafeHttpClient` |
| **DNS Rebinding** | Pre-resolved public IP pinned directly into socket connection | Verified in `tests/test_ssrf_guard.py` and `tests/test_ssrf_httpx_and_rdap_resilience.py` |
| **Untrusted Web DOM / Prompt Injection** | React text rendering (no raw HTML injection of page DOM), `PromptDefense`, deterministic `RiskPolicyEngine` | AI cannot alter `RiskStatus` |
| **Credential / Token Theft in Transit** | Remote backend URLs forced to `https://` in extension; `gmail_redirect_uri` forced to `https://` in `production` | Localhost dev defaults to `http://127.0.0.1:8000` only for local testing |
| **Unauthenticated Public API Abuse** | `auth_enforced=True` in `production` + sliding-window rate limiter | In-memory rate limiter is per-process; requires reverse-proxy / Redis limiting before horizontal scaling |
| **Malicious / Oversized PDF Payloads** | Streaming 5 MB cap, PDF page cap (15), `pypdf` deterministic text extraction only (no JS execution) | PDF embedded URLs scanned via SSRF-guarded URL pipeline |

---

## 3. Vulnerability Reporting Process

If you discover a security vulnerability, SSRF bypass, authentication flaw, or privacy leak during beta testing:

1. **Do not** disclose the issue in public bug trackers or exploit production/other users' data.
2. Collect minimal reproduction steps (URL/header pattern sanitized of real passwords/OTPs, HTTP status, correlation ID from `X-Correlation-ID`, and affected component).
3. Submit privately to the project maintainer / release lead through the private beta security channel provided with your tester invite.
4. Target acknowledgement within 48 hours for critical/high issues affecting SSRF, auth, token handling, or XSS.
