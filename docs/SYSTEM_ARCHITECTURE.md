# inkSentry — System Architecture

**Document Status:** Phase 1 Architecture Deliverable  
**Architectural Style:** Modular Monolith with Port-and-Adapter External Integrations

---

## 1. Architectural Overview & Style Decision

inkSentry uses a **Modular Monolith** backend architecture paired with a **Chrome Extension (Manifest V3)** client.

### Why a Modular Monolith (Instead of Microservices)?

- **Zero Distributed Overhead for MVP:** All 12 detection services run in-process via async Python (`asyncio`), eliminating inter-service RPC latency, message brokers, and multi-deployment operational complexity while keeping request latency low.
- **Strict Module Boundaries:** Each service exposes explicit Pydantic input/output models and Python `Protocol` interfaces, preventing circular coupling and ensuring zero duplicate URL-scanning logic.
- **Cost-Conscious Scaling:** A single containerized FastAPI service + SQLite (upgradable to PostgreSQL + Redis cache) can serve early-stage traffic on minimal infrastructure and scale horizontally once stateless caching/storage is externalized.
- **Future Extraction Path:** Heavyweight adapters (e.g., Threat Intelligence, AI Extraction, or future Gmail ingestion) sit behind asynchronous interfaces and can be moved to worker queues later without rewriting core orchestration or risk aggregation logic.

---

## 2. Technology Stack Evaluation & Selection

### 2.1 Frontend (Chrome Extension Manifest V3)

| Layer | Technology | Rationale |
|---|---|---|
| Platform | **Chrome Extension Manifest V3** | Runs safely at the point where users read webmail, LinkedIn, WhatsApp Web, or pasted links; enforces strict Content Security Policy (no remote scripts, no `eval`). |
| UI Framework | **React 18 + TypeScript** | Strong type safety mirroring backend Pydantic schemas; clean component reuse across the 3 independent module views (`Link`, `Email`, `LinkedIn`) and the shared `RiskReportViewer`. |
| Build Tool | **Vite** (with CRX/MV3 static bundle build) | Fast local HMR and deterministic production bundles without runtime overhead. |
| Browser Permissions | **Minimal Permissions (`storage` only for local preferences/API endpoint; optional user-triggered `activeTab` later)** | Zero `<all_urls>` host permissions, zero background content scripts, zero cookie/history/webRequest access. |

### 2.2 Backend (Shared Detection Engine & API)

| Layer | Technology | Rationale |
|---|---|---|
| Language & Runtime | **Python 3.12+** | Mature ecosystem for DNS (`dnspython`), email parsing (`email`, `dkimpy`, `authres`), IDN/domain parsing (`idna`, `tldextract`), async HTTP (`httpx`), and AI SDKs. |
| Web Framework | **FastAPI + Uvicorn** | Native async concurrency for parallel DNS/RDAP/Threat-Intel/AI I/O, automatic OpenAPI 3.1 contract generation, and high performance. |
| Validation & Contracts | **Pydantic v2** | Strict input validation, size bounds, canonical DTOs, and strict JSON Schema validation for AI outputs. |
| Async HTTP & SSRF Transport | **httpx + custom SSRF-safe DNS-pinning transport** | Allows manual redirect stepping (`follow_redirects=False`), strict timeouts, response byte caps, and socket-level private-IP blocking. |
| DNS & Domain Checks | **dnspython + RDAP (HTTPS JSON)** | Direct async DNS queries (`A`, `AAAA`, `MX`, `TXT`, `NS`) plus standardized RDAP lookups over HTTPS for domain age/registrar signals. |

### 2.3 Database & Caching Strategy

| Concern | MVP Choice | Production Scale Upgrade Path |
|---|---|---|
| Metadata & Cache Store | **SQLite (via SQLAlchemy 2.0 Async + `aiosqlite` behind a Repository interface)** | **PostgreSQL** via SQLAlchemy connection string swap; optional **Redis** for shared Threat-Intel/DNS TTL caching across multiple API replicas. |
| Stored Data | Scan metadata (`scan_id`, `input_type`, `status`, timestamps, findings summary without raw PII), plus short-TTL Threat-Intel & DNS/RDAP caches. | Same privacy-preserving metadata schema; raw email/LinkedIn text remains ephemeral in memory and is **never** persisted to disk. |

### 2.4 AI Integration Strategy (Provider-Independent Adapter)

- **Interface:** `AIExtractionPort` (`Protocol`) with concrete adapters (`OpenAIAdapter`, `GeminiAdapter`, `AnthropicAdapter`, `NullDeterministicAdapter`).
- **Role Boundary:** AI is strictly limited to:
  1. Extracting structured claims from unstructured emails/posts (claimed company, role, stipend, deadlines, contact channels, subtle manipulation cues).
  2. Generating a concise, human-readable summary grounded exclusively in the deterministic findings already produced.
- **Deterministic Resilience:** If AI is disabled, rate-limited, or returns invalid JSON, the pipeline degrades gracefully using deterministic regex/NLP extractors and template summaries—never crashing or blocking security checks.

### 2.5 Threat Intelligence Strategy & Provider Evaluation

Because threat-intelligence APIs vary significantly in **commercial licensing, rate limits, and cost**, inkSentry isolates all lookups behind a `ThreatIntelPort` adapter that supports fan-out across enabled providers and local cached feeds:

| Provider | Signal Type | Free Tier / Quota | Commercial-Use & Licensing Evaluation | Architectural Role |
|---|---|---|---|---|
| **Google Web Risk API** | Phishing, malware, social engineering URLs | 100,000 free calls/month (Google Cloud pricing applies beyond tier) | **Permitted for commercial production** under Google Cloud terms. | Primary commercial URL reputation provider. |
| **Google Safe Browsing API v4** | Phishing & malware URLs | 10,000 req/day | **Non-commercial use only.** Explicitly prohibited for commercial products. | Allowed only for local non-commercial dev/academic prototyping; never used in commercial prod. |
| **URLhaus (abuse.ch)** | Malware distribution URLs & payloads | Public API / downloadable CSV/JSON hostfile feeds (rate-limited; API key required for recent Auth-Key API policy) | Free for security research and many integrations; verify abuse.ch current Auth-Key & commercial terms before commercial launch. | High-value malware URL feed + local periodic feed sync option. |
| **OpenPhish / PhishTank** | Active phishing URLs | OpenPhish Community feed updates periodically; PhishTank requires API key / registration | OpenPhish Community is **non-commercial only** (commercial feed requires paid license). PhishTank availability/rate limits vary. | Optional feed adapter; use licensed commercial feed for production. |
| **VirusTotal API v3** | Multi-engine URL/domain reputation | Public API: 4 req/min, 500 req/day | Public API is **strictly non-commercial** and prohibits use in commercial services/products without enterprise license. | Dev/research validation only unless commercial license is procured. |

**Architectural Consequence:** The `ThreatIntelService` fans out concurrently to configured adapters, normalizes responses into a uniform `ThreatIntelMatch` schema, caches negative/positive hits with conservative TTLs (e.g., 15–60 min) to preserve quotas, and clearly records `source_reference` and `limitations` when providers are disabled or rate-limited.

---

## 3. Component Architecture: The 3 Modules & 12 Shared Services

### 3.1 User-Facing Module Orchestrators

Each user-facing endpoint routes to a thin module orchestrator that composes the shared services without duplicating detection logic:

1. **Module 1 — `LinkAnalysisOrchestrator` (`POST /api/v1/analyze/url`)**
   - Validates single URL input (`InputValidationService`).
   - Invokes `SharedUrlScanPipeline` once on the URL.
   - Maps findings through `RiskAggregationEngine` and `ReportGenerationService`.
2. **Module 2 — `EmailAnalysisOrchestrator` (`POST /api/v1/analyze/email`)**
   - Validates email submission (`InputValidationService`).
   - Parses sender, reply-to, headers (`Authentication-Results`, `Received`, `DKIM-Signature`), and body (`EmailOpportunityExtractionService`).
   - Extracts all URLs from body/HTML (`UrlExtractionService`) and passes unique URLs (capped, e.g., max 10) to **`SharedUrlScanPipeline`**—reusing Module 1's exact pipeline.
   - Runs `AIExtractionService` (if enabled) for claim extraction, checks sender/company domain & SPF/DMARC DNS records (`DomainDnsService`), evaluates email-specific scam rules (`DeterministicRulesEngine`), aggregates evidence (`EvidenceCollectionService` + `RiskAggregationEngine`), and builds the report (`ReportGenerationService`).
3. **Module 3 — `OpportunityAnalysisOrchestrator` (`POST /api/v1/analyze/opportunity`)**
   - Validates LinkedIn post text, optional recruiter/company details, and application URL (`InputValidationService`).
   - Extracts structured opportunity claims (`EmailOpportunityExtractionService` + `AIExtractionService`).
   - Extracts all embedded URLs + explicit application URL (`UrlExtractionService`) and scans them via **`SharedUrlScanPipeline`**—reusing Module 1's exact pipeline.
   - Performs safe company domain & official careers page verification where verifiable (`DomainDnsService` + SSRF-safe `RedirectAnalysisService`).
   - Evaluates job-scam deterministic rules (`DeterministicRulesEngine`), aggregates evidence, and returns the standardized report.

### 3.2 Responsibilities of the 12 Shared Detection Services

| # | Service | Core Responsibilities | Used By |
|---|---|---|---|
| **1** | **Input Validation Service** | Enforces payload schemas, strict length limits (URL ≤ 2,048 chars, body ≤ 50 KB, headers ≤ 32 KB), UTF-8 sanitization, control-character stripping, and rejection of unsupported/malformed inputs. | All 3 Modules |
| **2** | **Email and Opportunity Extraction Service** | Deterministically parses email headers (`From`, `Reply-To`, `Return-Path`, `Authentication-Results`, `DKIM-Signature`), extracts sender domains, strips HTML safely, and extracts baseline structured fields (emails, currency amounts, phone/WhatsApp handles, ATS hints) via regex/parsers. | Modules 2 & 3 |
| **3** | **URL Extraction Service** | Extracts explicit, inline, HTML `<a href>`, markdown, and defanged URLs (`hxxp://`, `[.]`) from email bodies and LinkedIn post text; deduplicates and caps scan count to prevent amplification abuse. | Modules 2 & 3 |
| **4** | **URL Normalization Service** | Refangs safe obfuscations (`hxxps://` -> `https://`), parses RFC 3986 components, rejects non-HTTP(S) schemes (`javascript:`, `data:`, `file:`), converts IDN hostnames to ASCII Punycode (`xn--...`) and Unicode representation, strips embedded credentials (`user:pass@`), normalizes default ports/paths, and extracts `eTLD+1` registrable domain. | Shared URL Pipeline (All 3 Modules) |
| **5** | **Threat Intelligence Service** | Queries configured `ThreatIntelPort` adapters concurrently with timeouts and SQLite TTL caching; normalizes verdicts without ever equating "no hit" to "safe". | Shared URL Pipeline (All 3 Modules) |
| **6** | **Domain and DNS Analysis Service** | Performs async DNS lookups (`A`, `AAAA`, `MX`, `NS`, `TXT` for SPF/DMARC), RDAP domain-age/registrar lookup over HTTPS, and safe company-domain alignment checks (verifying whether a claimed company domain resolves and hosts reachable careers pages). | Shared URL Pipeline + Modules 2 & 3 |
| **7** | **Redirect Analysis Service** | Traces HTTP redirect chains (`follow_redirects=False`, max 5 hops, HEAD/range-capped GET) using mandatory SSRF validation on every hop (DNS pre-resolution, private/loopback/link-local IP blocking, IP pinning against DNS rebinding). | Shared URL Pipeline + Module 3 |
| **8** | **Deterministic Rules Engine** | Applies transparent, versioned heuristic & policy rules: Punycode/mixed-script IDN homographs, Levenshtein/brand lookalike typosquatting, risky URL shorteners/free-form hosts for corporate claims, `From` vs `Reply-To` mismatch, SPF/DMARC fail/missing, registration fee patterns, guaranteed selection, urgency tactics, OTP/password/bank-detail requests. | All 3 Modules |
| **9** | **AI-Based Structured Extraction Service** | Calls `AIExtractionPort` with prompt-injection boundaries and strict JSON Schema validation to extract claimed company, role, stipend, recruiter name, and subtle manipulation signals from untrusted text; also drafts grounded summaries post-aggregation. Cannot assign final `status`. | Modules 2 & 3 (optional explanation for Module 1) |
| **10** | **Evidence Collection Service** | Normalizes heterogeneous outputs from Threat Intel, DNS/RDAP, Redirect Tracer, Deterministic Rules, and AI claim corroboration into standardized `Finding` objects with `code`, `severity`, `evidence_strength` (`Strong`/`Moderate`/`Weak`), `source_type`, `source_reference`, and `checked_at`. | All 3 Modules |
| **11** | **Risk Aggregation Engine** | Deterministic state machine that inspects all collected `Finding` objects and scan coverage telemetry (timeouts/failures) to assign the final `status` (`KNOWN MALICIOUS`, `HIGH RISK / SUSPICIOUS`, `NEEDS VERIFICATION`, `NO KNOWN THREAT DETECTED`, `UNABLE TO VERIFY`) plus `limitations`. | All 3 Modules |
| **12** | **Report Generation Service** | Assembles the unified API response DTO (`scan_id`, `input_type`, `status`, `summary`, `claims`, `findings`, `urls`, `limitations`, `recommended_action`, `checked_at`), maps findings to concrete safety recommendations, and persists anonymized scan metadata. | All 3 Modules |

---

## 4. Risk Aggregation Policy Logic

The **Risk Aggregation Engine** is strictly deterministic and rule-precedence ordered:

1. **Rule 1 — `KNOWN MALICIOUS`:** Assigned if **any** finding has `evidence_strength == Strong` and `source_type == threat_intel` confirming an active malware/phishing verdict on the submitted URL or any hop in its redirect chain.
2. **Rule 2 — `HIGH RISK / SUSPICIOUS`:** Assigned if:
   - Any `Strong` negative deterministic finding fires (e.g., request for registration/training fee alongside internship offer, request for OTP/password/PIN/banking credentials, confirmed IDN homograph or brand-impersonation typosquatting with credential/form lure), **OR**
   - Two or more `Moderate` risk findings corroborate across independent categories (e.g., `From`/`Reply-To` domain mismatch + unverified free-form/shortened application URL, or newly registered domain `< 30 days` + urgency + guaranteed selection).
3. **Rule 3 — `NEEDS VERIFICATION`:** Assigned if:
   - At least one `Moderate` risk finding or two or more `Weak` findings exist (e.g., corporate internship claim sent from free webmail `@gmail.com`, application points to generic `forms.gle` or URL shortener without fee demands, domain age unavailable/new without corroborating scam rules, or claimed company website cannot be matched to sender/application domain).
4. **Rule 4 — `UNABLE TO VERIFY`:** Assigned if no higher-risk condition matched **and** core verification coverage failed (e.g., all threat-intel providers timed out/unavailable AND DNS/redirect checks failed, or text input contained zero verifiable domains/URLs/headers).
5. **Rule 5 — `NO KNOWN THREAT DETECTED`:** Assigned only when minimum verification checks completed successfully, zero `Strong`/`Moderate` risk findings fired, and threat-intel returned clean. Always accompanied by a mandatory limitation noting that absence of detected threats does not guarantee safety.

---

## 5. Future-Ready Integration Boundaries

### 5.1 Authorized Gmail Integration Boundary (Deferred Post-MVP)

- **Interface:** `EmailIngestionPort`
- **MVP Implementation:** `ManualSubmissionIngestionAdapter` (accepts pasted fields / optional raw headers directly from `POST /api/v1/analyze/email`).
- **Future Implementation:** `GmailOAuthAdapter` using OAuth 2.0 PKCE with minimal `https://www.googleapis.com/auth/gmail.readonly` scope, fetching only the **single user-selected message** on explicit button click, converting it to the exact same `EmailAnalysisRequest` internal DTO, and passing it to `EmailAnalysisOrchestrator`. Zero detection code changes required.

### 5.2 User-Triggered Active-Tab Context Boundary (Deferred Post-MVP)

- **Chrome Extension Permission:** Requires explicit user click (`activeTab` permission, never persistent content scripts).
- **Behavior:** Only when the user clicks "Import from current page" inside the extension popup/sidepanel does an ephemeral script read visible selected text/URL on the active tab, pre-populate the form for user review, and wait for explicit submission. No silent scraping or background DOM monitoring.

---

## 6. Deep Intelligence Research Workflow for Uploaded Documents

```text
Document / Image (.pdf, .jpg, .jpeg, .png, .docx, .txt)
  └─> DocumentExtractionService (magic-byte/MIME, decompression/zip guard, QR decoder, OCRProviderPort)
        └─> DocumentClaimExtractor (PII/Aadhaar scrubbing, prompt-injection defense, page/OCR provenance)
              ├─> DocumentResearchOrchestrator (bounded SearchProvider + SafeHttpClient public fetch + SQLite research_cache)
              └─> SharedUrlScanPipeline (URL normalization, TI feeds, DNS/RDAP, redirects, DomainReputationService)
                    └─> DocumentCorrelationEngine (7 verification dimensions + contradiction & authority rules)
                          └─> Deterministic RiskPolicyEngine -> RiskReportResponse (document_analysis + document_verification)
```

- **OCR Providers (`backend/app/adapters/ocr/`):** Provider-independent `OCRProviderPort` with `TesseractOCRAdapter` (memory stdin/stdout), optional `CloudVisionOCRAdapter`, and `NullUnavailableOCRAdapter`. Unavailable or failed OCR never claims verification.
- **Research Providers (`backend/app/adapters/research/`):** Separate `ResearchProvider` abstraction (`TavilyResearchAdapter`, `BraveSearchResearchAdapter`, `NullResearchAdapter`) enforcing `LIVE_RESEARCH_NOT_CONFIGURED` honesty when disabled, bounded query/concurrency budgets, and mandatory SSRF-guarded `SafeHttpClient` retrieval.
