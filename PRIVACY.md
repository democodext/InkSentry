# inkSentry Privacy Notice (`v1.0.0-beta.1`)

This document describes exactly how inkSentry processes, stores, transmits, and retains data in the current implementation. It makes no unimplemented compliance or certification claims.

---

## 1. Core Privacy Principles

- **On-demand, user-initiated scanning only:** inkSentry never passively monitors browser history, never automatically scrapes open tabs, and never silently scans an inbox. Every scan requires an explicit user click (toolbar action, **Scan This Page**, **Scan Link**, **Analyze**, PDF upload, or context menu) and passes `consent_granted: true` / `user_initiated: true` in the request payload (`backend/app/schemas/ingestion.py`).
- **No raw content persistence on the backend:** Raw email bodies, raw headers, pasted messages, webpage text, and uploaded `.pdf`/`.txt` files are processed strictly in memory (`backend/app/storage/database.py`) and discarded after returning the `RiskReportResponse`.

---

## 2. What Data Is Processed

Depending on the action you trigger:

- **URL scans (`POST /api/v1/analyze/url`):** Submitted URL, source context channel (`whatsapp`, `sms`, `email`, `social_media`, `web`, `other`), resolved domain/DNS/RDAP metadata, and HTTP redirect destinations.
- **Page & message scans (`POST /api/v1/analyze`):** Active tab title, URL, visible page text (capped at `15,000` characters on page capture; `30,000` characters on manual paste), up to `25` visible links (`<= 10` embedded URLs analyzed), and page-visible sender metadata where applicable. Gmail account owner email addresses in webmail chrome are redacted on the client (`page-extractor.ts`).
- **Email scans (`POST /api/v1/analyze/email`):** Submitted sender/reply-to addresses, subject, body text, optional `Authentication-Results` / `Received` headers, and attachment metadata (filename, MIME type, byte size).
- **Document scans (`POST /api/v1/analyze/document`):** Uploaded `.pdf` or `.txt` file (`<= 5 MB`, up to `15` PDF pages), extracted in memory via `pypdf` (`DocumentExtractionService`).
- **Optional feedback (`POST /api/v1/scans/{scan_id}/feedback`):** User-selected assessment verdict (`looks_legitimate`, `suspicious`, `confirmed_fraudulent`) and optional short note.

---

## 3. What Data Is Stored (and Where)

### Backend SQLite Storage (`backend/app/storage/database.py`)

| Table | Stored Fields | Raw User Content Stored? | Retention |
|---|---|---|---|
| `scan_audit_metadata` | `scan_id` (UUID), `input_type`, `status`, `finding_codes_json`, `checked_at` | **No** | `30` days default (`INKSENTRY_SCAN_METADATA_RETENTION_DAYS`), purged on backend startup |
| `threat_cache` | `cache_key_sha256` (SHA-256 hash of normalized URL), `provider`, `verdict_json`, `expires_at_epoch` | **No** | Positive TTL `1800s`, negative TTL `300s` (default), expired rows purged on startup |
| `scan_user_assertions` | `assertion_id`, `scan_id`, `verdict`, `context_category`, `redacted_note` (PII-scrubbed), `reported_at` | **No** (PII-scrubbed note only) | Retained in local SQLite metadata file until deleted/purged |
| `gmail_oauth_states` | Ephemeral PKCE `state`, `code_verifier`, `connection_id`, `expires_at_epoch` | **No** | Short-lived OAuth handshake state |
| `gmail_oauth_tokens` | `connection_id`, `account_email`, `scope`, Fernet-encrypted `refresh_token` and `access_token`, `expires_at_epoch` | **No** (no email messages stored) | Until user calls `/disconnect` or DB is removed |

### Browser Extension Local Storage (`extension/src/services/storage-service.ts`)

- `chrome.storage.local`:
  - `inksentry_settings`: configured backend URL, optional API client token, request timeout, and theme mode.
  - `inksentry_scan_history`: up to **20** recent scan summaries (`scanId`, host/label, `status`, `checkedAt`, `source`). Clearable anytime from the **History** tab.
- `chrome.storage.session` (with `local` fallback):
  - `inksentry_pending_action`: temporary right-click context-menu URL or selected-text handoff (consumed immediately when the Side Panel reads it).
  - In-memory tab-scoped report cache (`tabOutcomeStoreRef` in `App.tsx`): cleared when a tab navigates away, closes, or the Side Panel closes.

---

## 4. Logging & PII Scrubbing

- **Privacy-preserving JSON logs (`backend/app/core/logging.py`):** Logs record timestamp, level, correlation ID, HTTP method, path, and status code. `PrivacyJsonFormatter` runs `sanitize_log_text()` to redact secret/key/token/OTP/password patterns and caps messages to 300 characters. `httpx` and `httpcore` loggers are raised to `WARNING` to avoid echoing inspected URLs.
- **PII Scrubber (`backend/app/security/pii_scrubber.py`):** Before any text is forwarded to an optional external AI adapter, obvious email addresses, phone numbers, and credential-like identifiers are redacted in memory.

---

## 5. Third-Party Services & Network Requests

Depending on deployment configuration:

- **Target URL DNS / RDAP / HTTP redirect destination:** When scanning a URL, the backend resolves DNS (`dnspython`), queries public RDAP (`https://rdap.org/domain/...` when `INKSENTRY_RDAP_ENABLED=true`), and performs bounded SSRF-guarded HTTP inspection on public destinations.
- **Threat Intelligence (disabled by default):** If `INKSENTRY_WEBRISK_API_KEY` or `INKSENTRY_URLHAUS_AUTH_KEY` is configured by the operator, normalized URLs/hashes are checked against Google Web Risk / URLhaus. When unconfigured, no external reputation calls are made.
- **AI Extraction (disabled by default):** Only if `INKSENTRY_AI_PROVIDER` (`openai` or `gemini`) and `INKSENTRY_AI_API_KEY` are configured is PII-scrubbed excerpt text sent to that provider. Default is `none` (local deterministic engine only).
- **Gmail OAuth (disabled by default):** Only if Google Cloud credentials are configured and the user explicitly clicks **Connect Gmail (Read-Only)** does the backend request `gmail.readonly` to fetch user-selected message headers/bodies on demand. Refresh tokens remain encrypted in the backend `TokenVault` and are never exposed to the browser extension.

---

## 6. Known Privacy Limitations

1. **Public DNS / RDAP / Redirect Queries:** Checking a URL's reachability or domain registration age sends network queries to DNS resolvers, `rdap.org`, and the public destination host (subject to SSRF blocking of private/internal ranges). Do not submit private intranet secrets.
2. **Unencrypted Local SQLite File:** SQLite does not use full-database encryption (only OAuth tokens inside `gmail_oauth_tokens` are Fernet-encrypted). Restrict filesystem access on the backend host.
3. **Browser Extension `apiToken` Storage:** If token auth is enabled, the tester's client token is stored in `chrome.storage.local` on their device.
4. **No Self-Service Server Deletion UI Yet:** Testers can clear local extension history in the UI; deleting server-side `scan_audit_metadata` or `scan_user_assertions` rows early requires removing/purging the backend SQLite file (or waiting for the 30-day startup purge).
