# inkSentry — Digital Safety & Threat Intelligence Platform

**Current Status:** **Phase 9 Complete + Deep Document Intelligence Research (`feature/document-deep-intelligence`)**

**inkSentry** is a universal digital safety platform combining a **Chrome/Edge Manifest V3 Side Panel extension** (`extension/`) and a **FastAPI modular monolith backend** (`backend/`). It analyzes suspicious URLs, phishing infrastructure, fake job and internship postings, recruitment emails, paid training/referral promotions, and offer documents with deterministic, evidence-first reporting.

> [!IMPORTANT]
> **Honest Assessment Standard:** inkSentry does **not** guarantee safety and cannot detect every scam or zero-day phishing campaign. It never labels unverified content as "Safe", keeps evidence deterministic rather than relying on opaque black-box verdicts, and transparently marks missing external integrations as `Not checked` or `Unable to verify`.

---

## Core Capabilities

- **Universal URL Threat Intelligence & Domain Reputation (`Phase 2 & Phase 9`):**
  - URL canonicalization, IDN/punycode checks, homograph/mixed-script and lookalike detection (`UrlNormalizationService`).
  - Bounded DNS (`A`/`AAAA`/`CNAME`/`MX`/`SPF`/`DMARC`) and RDAP registration-age lookups (`DomainDnsService`).
  - SSRF-guarded HTTP redirect tracing (`RedirectAnalysisService`, max 5 hops, DNS pre-resolution, IP pinning).
  - Multi-source threat-intel adapter architecture (`GoogleWebRiskAdapter`, `UrlhausAdapter`, `ThreatFoxAdapter`, `PhishTankAdapter`) with SHA-256 freshness-aware caching, per-provider circuit breakers, and explicit outage handling (`ThreatIntelService`).
  - Domain reputation & campaign correlation (`DomainReputationService` + SQLite `domain_observations` / `threat_indicators`) targeting aged compromised CMS credential paths, suspicious redirect destinations, and infrastructure drift without penalizing ordinary login routes, shared hosting, or standard SSO portals.
- **Dynamic Brand & Identity Intelligence (`Phase 8`):**
  - `DynamicBrandIntelligenceEngine` detects typosquatting, Unicode confusables, deceptive subdomains, and hiring-lure impersonation beyond static brand allowlists, correlated with `CompanyVerificationService` and `RecruiterVerificationService`.
- **Semantic Fraud & Opportunity Verification (`Phase 3 & Phase 7`):**
  - Context-aware page/message classification (`ContextClassifier`), `SemanticFraudAnalyzer`, `OpportunitySignalEngine`, and typed financial claim extraction (`program_fee`, `registration_fee`, `referral_reward`, `installment_schedule`, deposits, task-scam lures) with illustrative-example separation and strict evidence provenance.
- **Email Authentication & Deep Document Verification (`Phase 4, 6 & Deep Intelligence`):**
  - `EmailAuthenticationService` (`SPF`/`DKIM`/`DMARC` header inspection + DNS verification) and optional read-only Gmail OAuth 2.0 PKCE integration (`gmail.readonly`, Fernet-encrypted `TokenVault`).
  - Universal in-memory document & image extraction (`DocumentExtractionService`): `.pdf` (text + scanned/image-only pages), `.jpg`, `.jpeg`, `.png`, `.docx`, and `.txt` with magic-byte, MIME, zip-bomb, and image decompression-bomb validation, `OCRProviderPort` (`TesseractOCRAdapter`, `CloudVisionOCRAdapter`, `NullUnavailableOCRAdapter`), and OpenCV QR decoding.
  - Structured claim extraction (`DocumentClaimExtractor` with PII/Aadhaar scrubbing, prompt-injection defense, page/confidence provenance), bounded live public web research (`ResearchProvider`: `TavilyResearchAdapter`, `BraveSearchResearchAdapter`, `NullResearchAdapter` reporting `LIVE_RESEARCH_NOT_CONFIGURED`, SSRF-safe `SafeHttpClient` retrieval, SQLite `research_cache`), and deterministic evidence correlation (`DocumentCorrelationEngine` + `RiskPolicyEngine`).
- **Persistent Chrome/Edge Side Panel (`Stage 1 & 4.2.5–4.2.8`):**
  - Tab-scoped scan isolation, **Scan This Page**, **Scan This Link**, context-menu actions, manual message/email/PDF analysis, Light/Dark/System themes, and progressive disclosure (**Summary → View Full Evidence → Technical verification details**).

---

## Architecture Overview

```text
+-----------------------------------------------------------------------------+
| Chrome / Edge MV3 Side Panel Extension (extension/)                         |
| - React + TypeScript + Vite Side Panel UI (tab-scoped state & history)      |
| - Generic visible-DOM extractor (src/content/page-extractor.ts)             |
| - Context menus & offline/reconnect health monitoring                       |
| - Enforces HTTPS for any non-localhost backend endpoint                     |
+--------------------------------------+--------------------------------------+
                                       | HTTP (localhost) / HTTPS (remote)
                                       v
+-----------------------------------------------------------------------------+
| FastAPI Modular Monolith (backend/app/)                                     |
| - API & Auth: api/auth.py (per-tester HMAC tokens), api/middleware.py       |
| - Security Core: SafeHttpClient (SSRF guard + IP pinning), PIIScrubber,     |
|   PromptDefense, Fernet TokenVault                                          |
| - Pipelines & Intelligence:                                                 |
|   SharedUrlScanPipeline -> UrlNormalization, ThreatIntel, DomainDns,        |
|     RedirectAnalysis, DomainReputationService                               |
|   OpportunityAnalysisOrchestrator -> ContextClassifier, SemanticFraud,      |
|     DynamicBrandIntelligence, Company/Recruiter Verification                |
|   EmailAnalysisOrchestrator & DocumentExtractionService                     |
| - Deterministic Verdict Engine: RiskPolicyEngine (correlation groups, 5     |
|   risk tiers) & explicit CheckCoverageDTO diagnostics                       |
| - SQLite Persistence: metadata, TTL threat cache, beta tokens, domain       |
|   observations, threat indicators (raw user bodies are NOT persisted)       |
+-----------------------------------------------------------------------------+
```

For full design specifications, see [`docs/`](docs/):
- [`docs/SYSTEM_ARCHITECTURE.md`](docs/SYSTEM_ARCHITECTURE.md)
- [`docs/SECURITY_AND_PRIVACY.md`](docs/SECURITY_AND_PRIVACY.md)
- [`docs/API_SPECIFICATION.md`](docs/API_SPECIFICATION.md)
- [`docs/ARCHITECTURE_DIAGRAMS.md`](docs/ARCHITECTURE_DIAGRAMS.md)

---

## Technology Stack

- **Backend:** Python 3.12+, FastAPI, Pydantic v2, `httpx`, `dnspython`, `pypdf`, `cryptography`, SQLite, `pytest`
- **Extension:** Chrome Manifest V3 (`chrome.sidePanel`, `activeTab`, `scripting`, `contextMenus`, `storage`), React 18, TypeScript, Vite, Lucide icons, Vitest, Testing Library
- **Evaluation:** Reproducible 120-item benchmark harness and held-out suites (`evaluation/`)

---

## Backend Setup & Environment Configuration

From `backend/`:

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Verify server readiness:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/api/v1/health
```

### Environment Templates
- **Local Development:** [`backend/.env.example`](backend/.env.example) (defaults to `INKSENTRY_ENV=development`, local SQLite `./inksentry_meta.db`, and optional external keys disabled).
- **Controlled Remote Hosting:** [`backend/.env.beta.example`](backend/.env.beta.example) enforces `INKSENTRY_ENV=production`, mandatory `INKSENTRY_TOKEN_HASH_PEPPER`, explicit `chrome-extension://<ID>` CORS allowlists, trusted reverse-proxy IPs (`INKSENTRY_TRUSTED_PROXY_IPS`), and per-tester tokens managed via `python -m app.cli_tokens`.
- **Optional External Threat Intelligence, OCR, Research & AI Keys:**
  - `INKSENTRY_WEBRISK_API_KEY`, `INKSENTRY_URLHAUS_AUTH_KEY`, `INKSENTRY_THREATFOX_AUTH_KEY`, `INKSENTRY_PHISHTANK_API_KEY` (unconfigured by default; see [`THREAT_INTELLIGENCE.md`](THREAT_INTELLIGENCE.md)).
  - **Document OCR (`INKSENTRY_OCR_PROVIDER`):** `none` by default (`tesseract` local binary or `cloud_vision` with `INKSENTRY_OCR_API_KEY`; note Cloud Vision incurs Google Cloud OCR billing beyond free tier).
  - **Live Document Web Research (`INKSENTRY_RESEARCH_PROVIDER`):** `none` by default (explicitly reports `LIVE_RESEARCH_NOT_CONFIGURED`; supports `tavily` or `brave` via backend-only `INKSENTRY_RESEARCH_API_KEY`, subject to each provider's API subscription/rate limits).
  - `INKSENTRY_AI_PROVIDER` (`none` by default) and `INKSENTRY_AI_API_KEY` (optional structured extraction only; `RiskPolicyEngine` remains deterministic).
  - `INKSENTRY_GMAIL_CLIENT_ID`, `INKSENTRY_GMAIL_CLIENT_SECRET`, `INKSENTRY_GMAIL_TOKEN_ENCRYPTION_KEY` (unconfigured by default).

Never commit `.env`, API keys, OAuth client secrets, Fernet keys, or SQLite `.db` files.

---

## Extension Build & Loading Unpacked in Chrome / Edge

From `extension/`:

```powershell
npm install
npm run typecheck
npm run build
```

Production assets are built into `extension/dist/` (reproducible build output excluded from Git).

To load in **Google Chrome** or **Microsoft Edge**:

1. Ensure the backend is running locally (`http://127.0.0.1:8000`) or hosted over HTTPS.
2. Open `chrome://extensions/` (or `edge://extensions/`).
3. Enable **Developer mode**.
4. Click **Load unpacked** and select `extension/dist`.
5. Click the **inkSentry** toolbar icon to open the persistent Side Panel.
6. Confirm the header status indicator shows **Online** (or configure a remote `https://` backend URL and tester token in **Settings**).

---

## Running Tests & Benchmarks

- **Backend unit & integration suite** (from `backend/`):
  ```powershell
  python -m pytest -q
  ```
- **Extension typecheck, tests, and build** (from `extension/`):
  ```powershell
  npm run typecheck
  npm test
  npm run build
  ```
- **Phase 9 benchmark & held-out verification** (from repo root):
  ```powershell
  python evaluation/benchmark_runner.py --prefix phase9_verify
  python evaluation/heldout_phase9_threat_intel.py --prefix phase9_heldout_verify
  ```

### Phase 9 Verified Baseline Summary
- **Backend pytest:** `198 passed`
- **Extension Vitest:** `40 passed` across 4 test files (`TypeScript` & `Vite` production builds passing)
- **120-item Benchmark (`evaluation/reports/phase9_after_summary.json`):** Precision `1.0000`, Strict Recall `0.8871`, Caution-Inclusive Recall `0.9839`, False Positive Rate `0.0000`, `1` missed-clean case (`H-SCM-10`)
- **22-item Held-Out Threat-Intel Suite (`evaluation/reports/phase9_heldout_summary.json`):** Precision `1.0000`, Strict Recall `0.9000`, Caution-Inclusive Recall `1.0000`, Outage Safety `2/2` (`UNABLE TO VERIFY`)

---

## Risk Verdict Meanings

| Verdict | Meaning |
|---|---|
| `KNOWN MALICIOUS` | Matched a confirmed malicious threat-intelligence indicator (or direct malicious classification rule). Do not open links or share information. |
| `HIGH RISK / SUSPICIOUS` | Multiple corroborating risk indicators (such as deceptive brand lookalikes, compromised credential paths, upfront fees, or scam structures). Avoid paying or sharing credentials. |
| `NEEDS VERIFICATION` | Unresolved verification gaps or caution signals (e.g., newly registered domain, missing sender auth, unverified employer). Verify independently via official domains. |
| `UNABLE TO VERIFY` | Insufficient accessible content or critical external checks failed/timed out (for example, SSRF/network block or provider outage). |
| `NO KNOWN THREAT DETECTED` | Completed checks identified no threat indicators. **Not a guarantee of safety**—check **View Full Evidence** to see which checks ran or were `Not checked`. |

---

## Privacy, Security & Operational Limitations

- **No Raw Content Persistence:** Scan metadata and bounded TTL threat-cache entries store structural/hashed metadata rather than raw email bodies or pasted messages.
- **SSRF & Privilege Boundaries:** All backend outbound fetches use `SafeHttpClient` (blocks loopback/private/link-local/cloud-metadata/RFC-5737 ranges, pins validated IPs, caps redirects at 5 and bodies at 64 KB). The extension avoids blanket `<all_urls>` host permissions.
- **Threat-Intel & Gmail Mock/Unconfigured Boundaries:** In this repository's default configuration, external reputation feeds (`Google Web Risk`, `URLhaus`, `ThreatFox`, `PhishTank`) and `Gmail OAuth` have no credentials configured; Phase 9 adapter coverage and outage safety are verified against deterministic mocked HTTP transports rather than live provider keys.
- **Single-Node SQLite Deployment:** Suitable for local runs and small single-instance controlled beta deployments; horizontal scaling requires migrating SQLite and in-memory IP rate limiters to shared stores.

See [`PRIVACY.md`](PRIVACY.md), [`SECURITY.md`](SECURITY.md), [`DEPLOYMENT.md`](DEPLOYMENT.md), [`THREAT_INTELLIGENCE.md`](THREAT_INTELLIGENCE.md), and [`BETA_TESTING.md`](BETA_TESTING.md) for operational details.
