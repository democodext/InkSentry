# inkSentry — Implementation Roadmap

**Document Status:** Phase 1 Architecture Deliverable  
**Approach:** Incremental, Security-First Delivery of Modular Monolith + MV3 Extension

---

## 1. Development Phases & Milestones

### Phase 1 — Backend Foundation & Security Core
**Goal:** Establish the FastAPI modular monolith skeleton, data contracts, storage layer, and mandatory SSRF/privacy primitives before writing any external integration.

- **Deliverables:**
  - FastAPI project setup (`pyproject.toml`, `config.py`, `main.py`, middleware for request size/rate limits, `error_handlers.py`).
  - Canonical Pydantic v2 schemas (`RiskReportResponse`, `FindingDTO`, `UrlScanDTO`, request DTOs).
  - SQLite async database setup (`ScanRepository`, `CacheRepository`) storing anonymized metadata and TTL caches only.
  - `ssrf_guard.py` (`SafeHttpClient` with IP validation, DNS pinning, manual redirect control, timeouts, byte caps).
  - `pii_scrubber.py` and `prompt_defense.py`.
  - `GET /api/v1/health` endpoint.
- **Exit Milestone:** Automated security test suite proving localhost, RFC 1918, cloud metadata (`169.254.169.254`), IPv4-mapped IPv6, and redirect-to-private-IP SSRF payloads are all blocked.

---

### Phase 2 — Shared URL Detection Pipeline & Module 1 (Universal Fake Link Detector)
**Goal:** Build Services 1, 3, 4, 5, 6, 7, 8 (URL rules), 10, 11, 12 and deliver Module 1 end-to-end.

- **Dependencies:** Phase 1 complete.
- **Deliverables:**
  - `InputValidationService` and `UrlNormalizationService` (defang handling, Punycode/IDN detection, `eTLD+1`).
  - `ThreatIntelService` + `ThreatIntelPort` adapters (`LocalBlocklistAdapter`, `UrlhausAdapter`, `WebRiskAdapter`).
  - `DomainDnsService` (async DNS `A`/`AAAA`/`MX`/`TXT` + HTTPS RDAP domain age lookup).
  - `RedirectAnalysisService` backed by `SafeHttpClient` (max 5 hops).
  - `DeterministicRulesEngine` (URL rule pack: typosquatting/lookalike brands, homograph/mixed-script IDN, risky shorteners, suspicious paths/TLDs).
  - `EvidenceCollectionService`, `RiskAggregationEngine`, `ReportGenerationService`.
  - `SharedUrlScanPipeline` + `LinkAnalysisOrchestrator` + `POST /api/v1/analyze/url`.
- **Exit Milestone:** `POST /api/v1/analyze/url` passes contract, unit, and mocked integration tests for all 5 risk statuses.

---

### Phase 3 — Module 2 (Email Internship Detector)
**Goal:** Deliver email header/content analysis while reusing the exact Phase 2 URL scanner.

- **Dependencies:** Phase 2 (`SharedUrlScanPipeline` + Aggregation).
- **Deliverables:**
  - `EmailOpportunityExtractionService` (header parser for `From`, `Reply-To`, `Return-Path`, `Authentication-Results`, `DKIM-Signature`, plus body extraction).
  - `UrlExtractionService` (extracts links from plain text/HTML/defanged text and delegates to `SharedUrlScanPipeline`).
  - `DomainDnsService` extensions for sender domain `MX`, `SPF`, and `DMARC` TXT checks.
  - `AIExtractionService` + `AIExtractionPort` (`NullDeterministicAdapter` + LLM structured JSON adapter with strict schema validation and fallback).
  - Email scam rule pack in `DeterministicRulesEngine` (registration fees, guaranteed selection, urgency, OTP/password/bank requests, `From`/`Reply-To` mismatch, SPF/DMARC pass disclaimer).
  - `EmailAnalysisOrchestrator` + `POST /api/v1/analyze/email`.
- **Exit Milestone:** Email detector accurately detects fee scams, `From`/`Reply-To` spoofing, embedded malicious URLs, and explicitly notes that passing SPF/DKIM/DMARC does not prove legitimacy.

---

### Phase 4 — Module 3 (LinkedIn Internship Detector)
**Goal:** Deliver LinkedIn opportunity analysis with company/application domain verification and shared URL scanning.

- **Dependencies:** Phase 2 & Phase 3 (`SharedUrlScanPipeline`, `AIExtractionService`, extraction pipeline).
- **Deliverables:**
  - Opportunity extraction refinements (company name, role, stipend, recruiter info, ATS vs. generic form detection).
  - Safe company website and official careers-page verification (`DomainDnsService` + `SafeHttpClient` title/reachability check, no scraping or headless browser).
  - Application domain alignment checks (e.g., corporate claim vs. `forms.gle` / `bit.ly` / unrelated domain).
  - `OpportunityAnalysisOrchestrator` + `POST /api/v1/analyze/opportunity`.
- **Exit Milestone:** Opportunity detector handles LinkedIn post text + application URLs with zero scraping, zero background DOM access, and full URL pipeline reuse.

---

### Phase 5 — Chrome Extension (Manifest V3) & End-to-End Integration
**Goal:** Build the user-facing React + TypeScript Chrome Extension connecting all 3 modules to the FastAPI backend.

- **Dependencies:** Phases 2–4 API endpoints stable.
- **Deliverables:**
  - MV3 `manifest.json` with minimal permissions (`storage` + backend API `host_permissions` only).
  - Three independent tab views (`LinkDetectorPanel`, `EmailDetectorPanel`, `OpportunityPanel`).
  - Shared `RiskReportViewer` displaying status, claims, findings with evidence strength & source references, URL breakdown, limitations, and recommended actions.
  - `PrivacyNoticeBanner` reminding users never to submit passwords or OTPs.
  - End-to-end tests connecting extension UI components to FastAPI test server.
- **Exit Milestone:** Unpacked extension loads cleanly in Chrome, runs all 3 workflows against local FastAPI, and passes MV3 CSP checks.

---

### Phase 6 — Hardening, Licensing Audit & Future Boundaries
**Goal:** Prepare for production deployment and optional post-MVP enhancements.

- **Deliverables:**
  - Commercial Threat-Intel provider verification (ensuring Google Web Risk / licensed feeds replace any non-commercial dev keys).
  - PostgreSQL + Redis migration validation under load tests.
  - Security regression audit (rate limiting, payload fuzzing, prompt-injection adversarial corpus).
  - Optional post-MVP extensions (only after explicit user consent & platform review):
    - `GmailOAuthAdapter` implementing `EmailIngestionPort` (per-message read-only fetch).
    - Explicit user-clicked `activeTab` prefill helper in the extension.

---

## 2. Testing Strategy

| Test Layer | Scope & Focus | Key Assertions |
|---|---|---|
| **Unit Tests** | Each of the 12 services in isolation | RFC 3986 & Punycode edge cases; regex/deterministic rules; Risk Aggregation precedence; zero probability scores emitted. |
| **Security & Adversarial Tests** | `ssrf_guard.py`, `prompt_defense.py`, `pii_scrubber.py`, API middleware | Blocks `127.0.0.1`, `::1`, `169.254.169.254`, `10.0.0.1`, `::ffff:127.0.0.1`, open redirect to localhost, DNS rebinding simulation, >5 redirect hops, >128 KB payloads, prompt-injection attempts trying to force `"NO KNOWN THREAT DETECTED"`. |
| **Contract & Integration Tests** | All 4 `/api/v1/*` endpoints with mocked external HTTP/DNS/TI/AI | All 3 modules invoke `SharedUrlScanPipeline` (no duplicated URL scanner); uniform `RiskReportResponse` schema; graceful fallback when AI or Threat Intel times out (`UNABLE TO VERIFY` or limitation listed). |
| **Frontend Component Tests** | React + TypeScript extension panels & `RiskReportViewer` | Form validation, no `dangerouslySetInnerHTML`, accurate rendering of all 5 risk statuses and limitations. |

---

## 3. MVP vs. Future Enhancements Summary

| Capability | MVP | Future Enhancement |
|---|---|---|
| Universal Link Detector | Manual paste + shared URL pipeline | Optional context-menu "Scan Link with inkSentry" (explicit right-click only) |
| Email Internship Detector | Paste subject/sender/body + optional headers | Authorized `GmailOAuthAdapter` (`gmail.readonly`, single user-selected email) |
| LinkedIn Opportunity Detector | Paste post text + application URL | User-clicked `activeTab` prefill (no scraping, no background observer) |
| Storage & Deployment | Single FastAPI container + SQLite | Multi-replica FastAPI + PostgreSQL + Redis cache |
| Threat Intelligence | Local blocklist + free/dev adapter (non-commercial dev only) | Licensed Google Web Risk + commercial phishing/malware feeds |
