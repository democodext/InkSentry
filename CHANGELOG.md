# Changelog

All notable changes implemented in **inkSentry** are documented below.

## [Unreleased] — Deep Intelligence Research for Uploaded Documents (`feature/document-deep-intelligence`)

### Added
- **Phase A — Universal Document & Image Ingestion (`document_analysis.py`, `app/adapters/ocr/`):**
  - Added `.jpg`, `.jpeg`, `.png`, and `.docx` alongside `.pdf` and `.txt`, enforced extension, MIME, and magic-byte validation, Pillow decompression-bomb/dimension bounds, DOCX zip-bomb/path-traversal caps, OpenCV QR code URL extraction, and scanned/image-only PDF detection behind `OCRProviderPort` (`TesseractOCRAdapter`, `CloudVisionOCRAdapter`, `NullUnavailableOCRAdapter`).
- **Phase B — Structured Document Claims & Live Research Engine (`document_research.py`, `document_claim_extractor.py`, `app/adapters/research/`, `research_orchestrator.py`):**
  - Extracted organization (legal name, CIN/LLPIN/GSTIN, domain, jurisdiction), issuer, and document artifact claims with page/OCR provenance, Aadhaar/OTP/token scrubbing, and prompt-injection flagging.
  - Added `ResearchProvider` adapters (`TavilyResearchAdapter`, `BraveSearchResearchAdapter`, `NullResearchAdapter` emitting `LIVE_RESEARCH_NOT_CONFIGURED`), `SafeHttpClient`-only public source retrieval, jurisdiction-aware query prioritization (e.g., India MCA/AICTE/UGC), circuit breaking, concurrency caps, and SQLite `research_cache`.
- **Phase C — Evidence Correlation & Deterministic Risk Policy (`document_correlation.py`):**
  - Evaluated 7 independent verification dimensions, source authority classification (`official_primary`, `company_controlled`, `independent_reputable`, `user_review_or_complaint`, `search_snippet`), contradiction checks (registration mismatch, portal rejection, domain mismatch, expired/conflicting dates, QR mismatch), and `DocumentVerificationDTO` integrated into `RiskPolicyEngine`.
- **Phase D — Side Panel Document Research Experience (`CommSecurityPanel.tsx`, `DocumentVerificationView.tsx`):**
  - Updated document upload UI for PDF/JPG/JPEG/PNG/DOCX/TXT with progressive-disclosure views for Document Overview, OCR coverage, Extracted Claims, Live Research coverage, 7-dimension Verification Matrix, and source-linked Evidence.

## [1.0.0-beta.1] — 2026-12-12

### Added
- **Stage 0 — Foundation & Security Core:**
  - Centralized `SafeHttpClient` (`backend/app/security/ssrf_guard.py`) with DNS pre-resolution, IP pinning (`_PinnedSSRFNetworkBackend`), redirect hop revalidation (max 5 hops), 64 KB response limit, strict timeouts, and private/loopback/link-local/metadata IP blocking.
  - Privacy controls: `PIIScrubber`, `PromptDefense`, and `PrivacyJsonFormatter` structured JSON logging.
  - Deterministic 5-status `RiskPolicyEngine` (`KNOWN MALICIOUS`, `HIGH RISK / SUSPICIOUS`, `NEEDS VERIFICATION`, `UNABLE TO VERIFY`, `NO KNOWN THREAT DETECTED`) with correlation-group deduplication.
  - Pure ASGI middleware for per-route request body limits, sliding-window IP rate limiting, strict CORS allowlisting, correlation IDs, and security headers.
  - SQLite metadata & SHA-256 TTL threat-cache repositories with startup retention purge.
- **Stage 1 — Universal Chrome/Edge MV3 Side Panel Extension:**
  - Persistent Chrome Side Panel UI (`extension/src/popup/`) with tab-scoped report isolation, `Scan This Page`, `Scan This Link`, context-menu actions, Manual Paste, Settings, and 20-item History.
  - Generic visible-DOM extractor (`page-extractor.ts`) with minimal permissions (`activeTab`, `scripting`, `contextMenus`, `storage`, `sidePanel`, `tabs`) and optional `https://*/*` grant only when needed.
- **Stage 2 — URL Threat Intelligence Pipeline:**
  - `UrlNormalizationService` (IDN/punycode, homograph/mixed-script & lookalike detection, safe refanging), `DomainDnsService` (DNS + bounded failure-tolerant RDAP domain age), `RedirectAnalysisService`, and adapter ports for Google Web Risk and URLhaus.
- **Stage 3 — Opportunity & Recruitment Intelligence:**
  - `ContextClassifier`, `OpportunityExtractionService`, `CompanyVerificationService`, `RecruiterVerificationService`, and `OpportunitySignalEngine`.
  - Financial claim classification (`referral_reward`, `program_fee`, `registration_fee`, `installment_schedule`, `internship_stipend`, etc.), illustrative-example separation, deduplication, and provenance tracking.
- **Stage 4 — Email Auth, Document Analysis & Gmail OAuth Boundary:**
  - `EmailAuthenticationService` (`SPF`/`DKIM`/`DMARC` header parsing + live DNS SPF/DMARC corroboration) and `DocumentExtractionService` (in-memory `.pdf`/`.txt` parsing up to 5 MB / 15 pages).
  - Read-only Google Gmail OAuth 2.0 PKCE integration (`gmail.readonly`) with Fernet-encrypted backend `TokenVault`.
  - User assessment assertion endpoint (`POST /api/v1/scans/{scan_id}/feedback`) kept strictly separate from verified intelligence.
- **Stage 4.2.8 & Verdict Consistency Audit:**
  - White + Orange Side Panel UI with Light/Dark/System themes, progressive disclosure (**Summary → View Full Evidence → Technical verification details**), and `Partially checked` vs `Unable to verify` status alignment across backend and UI.
- **Stage 5.0 & 5.1 (Phases 1–2) — Controlled Beta Engineering & Per-Tester Auth:**
  - Beta documentation (`README.md`, `PRIVACY.md`, `SECURITY.md`, `BETA_TESTING.md`, `BETA_RELEASE_CHECKLIST.md`), `backend/.env.beta.example`, and real-world accuracy evaluation schema (`evaluation/`).
  - Production startup fail-fast validation (`config.py`, `main.py`, `hide_input_in_errors=True`), mandatory `INKSENTRY_TOKEN_HASH_PEPPER`, disabled-by-default legacy CSV fallback, CSPRNG per-tester HMAC-SHA256 tokens (`beta_tester_tokens`, `cli_tokens.py`), per-subject Gmail OAuth isolation, trusted reverse-proxy IP resolution, and isolated failed-auth rate limiting.

### Known Limitations
- **Threat Intelligence & AI Providers:** External reputation lookups (`INKSENTRY_WEBRISK_API_KEY`, `INKSENTRY_URLHAUS_AUTH_KEY`) and AI extraction (`INKSENTRY_AI_PROVIDER`) default to unconfigured/`none`; scans disclose `Not checked` / deterministic-only mode accurately.
- **Gmail OAuth Production Status:** Google Cloud OAuth credentials (`gmail.readonly`) are unconfigured by default and require Google OAuth app verification + CASA Tier 2 security assessment before public multi-user rollout.
- **Single-Node Persistence & Rate Limiting:** Backend currently uses local SQLite (`inksentry_meta.db`) and per-process in-memory IP rate limiting; multi-worker / multi-instance production requires PostgreSQL and distributed rate limiting (e.g., Redis / API gateway).
- **Chrome Web Store Packaging:** Extension is currently distributed as an unpacked `dist/` build for closed beta testing; CWS listing assets and store review are pending.
