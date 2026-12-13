# inkSentry Backend — Modular Monolith (Stages 0, 2, 3 & 4)

Modular monolith backend for **inkSentry**, built with Python 3.12+, FastAPI, Pydantic v2, `httpx`, `dnspython`, `cryptography`, and `pypdf`.

---

## Directory Layout

- `app/core/` — Settings (`config.py`), privacy-preserving JSON logging (`logging.py`), and domain exceptions (`exceptions.py`).
- `app/security/` — `ssrf_guard.py` (centralized IP-pinned HTTP inspection), `pii_scrubber.py`, `prompt_defense.py`, and `token_vault.py` (Fernet encryption at rest for OAuth tokens).
- `app/schemas/` — Canonical Pydantic v2 enums, `ContentEnvelope`, `RiskReportResponse`, `EmailAuthSummaryDTO`, `DocumentAnalysisDTO`, and `ErrorResponse`.
- `app/api/` — Pure ASGI middleware (per-route size limits, bounded rate limiting, correlation IDs, security headers), API token auth, error handlers, and `/api/v1/*` routes.
- `app/classification/`, `app/extraction/`, `app/opportunity_intel/` — Context classifier, structured entity extractor, signal engine, and company/recruiter verifiers.
- `app/integrations/gmail/` — Official Google OAuth 2.0 (`gmail.readonly`) PKCE client & read-only message fetcher.
- `app/services/` — `url_normalization.py`, `threat_intel.py`, `domain_dns.py`, `redirect_analysis.py`, `email_auth.py`, `document_analysis.py`.
- `app/orchestrators/` — `url_pipeline.py`, `opportunity_pipeline.py`, `email_pipeline.py`.
- `app/storage/` — SQLite metadata, SHA-256 threat cache, PKCE state, and encrypted OAuth tokens (never persists raw email bodies or documents).

---

## Local Setup

From `backend/`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
```

---

## Gmail OAuth 2.0 Setup & Verification Considerations

1. **Google Cloud Console Setup:**
   - Create/select a Google Cloud project and enable the **Gmail API**.
   - Configure the **OAuth consent screen** (External or Internal for Workspace testing) and add ONLY the non-modifying scope:
     `https://www.googleapis.com/auth/gmail.readonly`
   - Create an **OAuth 2.0 Client ID** (Web application) and add the authorized redirect URI:
     `http://127.0.0.1:8000/api/v1/integrations/gmail/callback`
2. **Required Environment Variables in `backend/.env`:**
   - `INKSENTRY_GMAIL_CLIENT_ID`
   - `INKSENTRY_GMAIL_CLIENT_SECRET`
   - `INKSENTRY_GMAIL_REDIRECT_URI=http://127.0.0.1:8000/api/v1/integrations/gmail/callback`
   - `INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY` (generate via `python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"`)
3. **Production Verification & Assessment Notice:**
   - `gmail.readonly` is classified by Google as a **restricted scope**. Before public multi-user production launch (beyond Google Cloud Testing mode test-user allowlists), Google requires **OAuth app verification** and an independent **CASA Tier 2 (Cloud Application Security Assessment)** security audit.
   - Live Gmail OAuth should not be considered production-ready until configured with real Google Cloud credentials and tested end-to-end with an authorized test mailbox.

---

## Running Backend & Tests

```powershell
# Start server locally
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000 --reload

# Run full pytest suite
python -m pytest -v
```
