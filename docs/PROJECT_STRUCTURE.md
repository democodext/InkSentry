# inkSentry — Proposed Project Structure

**Document Status:** Phase 1 Architecture Deliverable  
**Repository Layout:** Clean Monorepo (`backend/`, `extension/`, `docs/`)

---

## 1. Top-Level Directory Tree

```text
inksentry/
├── docs/                                  # Architecture & specification documents (Phase 1)
│   ├── PRODUCT_REQUIREMENTS.md
│   ├── SYSTEM_ARCHITECTURE.md
│   ├── ARCHITECTURE_DIAGRAMS.md
│   ├── API_SPECIFICATION.md
│   ├── SECURITY_AND_PRIVACY.md
│   ├── PROJECT_STRUCTURE.md
│   └── IMPLEMENTATION_ROADMAP.md
│
├── backend/                               # FastAPI Modular Monolith
│   ├── pyproject.toml                     # Python dependencies, ruff/mypy/pytest config
│   ├── .env.example                       # Non-secret environment variable template
│   ├── alembic/                           # Optional DB migrations when scaling to PostgreSQL
│   ├── app/
│   │   ├── main.py                        # FastAPI app factory, middleware, lifespan hooks
│   │   ├── config.py                      # Pydantic Settings (timeouts, limits, provider toggles)
│   │   ├── dependencies.py                # FastAPI DI wiring for services, adapters & repositories
│   │   │
│   │   ├── api/                           # HTTP layer (thin routers only)
│   │   │   ├── middleware.py              # Request size cap, rate limiter, correlation ID, security headers
│   │   │   ├── error_handlers.py          # Standardized ErrorResponse handlers (no stack trace leaks)
│   │   │   └── v1/
│   │   │       ├── router.py              # Aggregates /api/v1 endpoints
│   │   │       ├── health.py              # GET /api/v1/health
│   │   │       ├── analyze_url.py         # POST /api/v1/analyze/url (Module 1)
│   │   │       ├── analyze_email.py       # POST /api/v1/analyze/email (Module 2)
│   │   │       └── analyze_opportunity.py # POST /api/v1/analyze/opportunity (Module 3)
│   │   │
│   │   ├── schemas/                       # Pydantic v2 API & internal DTO contracts
│   │   │   ├── common.py                  # Enums (RiskStatus, EvidenceStrength, Severity, SourceType)
│   │   │   ├── requests.py                # UrlAnalyzeRequest, EmailAnalyzeRequest, OpportunityAnalyzeRequest
│   │   │   ├── responses.py               # RiskReportResponse, FindingDTO, UrlScanDTO, ClaimsDTO, ErrorResponse
│   │   │   └── ai_contracts.py            # Strict extra="forbid" schema for AI extraction outputs
│   │   │
│   │   ├── orchestrators/                 # Thin module workflows (zero duplicated URL scan logic)
│   │   │   ├── url_pipeline.py            # SharedUrlScanPipeline (Services 4, 5, 6, 7 + URL rules)
│   │   │   ├── link_orchestrator.py       # Module 1: Calls SharedUrlScanPipeline -> Aggregator -> Report
│   │   │   ├── email_orchestrator.py      # Module 2: Email extraction + SharedUrlScanPipeline -> Aggregator
│   │   │   └── opportunity_orchestrator.py# Module 3: Opportunity extraction + SharedUrlScanPipeline -> Aggregator
│   │   │
│   │   ├── services/                      # The 12 Independent Shared Detection Services
│   │   │   ├── input_validation.py        # 1. Input Validation Service
│   │   │   ├── content_extraction.py      # 2. Email and Opportunity Extraction Service
│   │   │   ├── url_extraction.py          # 3. URL Extraction Service
│   │   │   ├── url_normalization.py       # 4. URL Normalization Service (RFC 3986, IDN/Punycode, defanging)
│   │   │   ├── threat_intel.py            # 5. Threat Intelligence Service (fan-out + cache)
│   │   │   ├── domain_dns.py              # 6. Domain and DNS Analysis Service (DNS + RDAP + SPF/DMARC)
│   │   │   ├── redirect_analysis.py       # 7. Redirect Analysis Service (manual hop stepping)
│   │   │   ├── rules_engine.py            # 8. Deterministic Rules Engine (URL, Email, Opportunity rule packs)
│   │   │   ├── ai_extraction.py           # 9. AI-Based Structured Extraction Service (with fallback)
│   │   │   ├── evidence_collection.py     # 10. Evidence Collection Service
│   │   │   ├── risk_aggregation.py        # 11. Risk Aggregation Engine (deterministic status policy)
│   │   │   └── report_generation.py       # 12. Report Generation Service
│   │   │
│   │   ├── security/                      # Security enforcement primitives
│   │   │   ├── ssrf_guard.py              # IP validation, DNS pre-check, socket IP-pinning SafeHttpClient
│   │   │   ├── prompt_defense.py          # Randomized delimiters, token caps, injection pattern guards
│   │   │   └── pii_scrubber.py            # Masks OTPs, tokens, card/ID numbers prior to AI or logs
│   │   │
│   │   ├── adapters/                      # External provider ports & implementations
│   │   │   ├── threat_intel/
│   │   │   │   ├── base.py                # ThreatIntelPort Protocol
│   │   │   │   ├── webrisk_adapter.py     # Google Web Risk API (commercial-ready)
│   │   │   │   ├── urlhaus_adapter.py     # abuse.ch URLhaus adapter
│   │   │   │   └── local_blocklist.py     # Local seed/offline test feed adapter
│   │   │   ├── ai/
│   │   │   │   ├── base.py                # AIExtractionPort Protocol
│   │   │   │   ├── openai_adapter.py      # OpenAI structured JSON adapter
│   │   │   │   ├── gemini_adapter.py      # Gemini structured JSON adapter
│   │   │   │   └── null_adapter.py        # Deterministic no-AI fallback adapter
│   │   │   └── ingestion/
│   │   │       ├── base.py                # EmailIngestionPort Protocol (future Gmail boundary)
│   │   │       └── manual_adapter.py      # MVP manual email submission adapter
│   │   │
│   │   └── storage/                       # Persistence abstraction (SQLite MVP -> PostgreSQL Prod)
│   │       ├── database.py                # SQLAlchemy async engine & session setup
│   │       ├── models.py                  # ScanAuditRecord & ThreatCacheRecord ORM models
│   │       └── repositories.py            # ScanRepository & CacheRepository interfaces
│   │
│   └── tests/
│       ├── unit/                          # Per-service tests (normalization, rules, aggregation, etc.)
│       ├── security/                      # SSRF bypass tests, DNS rebinding mocks, prompt-injection tests
│       └── integration/                   # End-to-end FastAPI endpoint tests with mocked external APIs
│
└── extension/                             # Chrome Extension Manifest V3 (TypeScript + React + Vite)
    ├── package.json
    ├── tsconfig.json
    ├── vite.config.ts
    ├── public/
    │   ├── manifest.json                  # MV3 manifest with minimal permissions
    │   └── icons/                         # Extension icons (16, 48, 128)
    └── src/
        ├── App.tsx                        # Module switcher (Link / Email / LinkedIn) & layout
        ├── main.tsx                       # Extension popup/sidepanel entrypoint
        ├── types/
        │   └── report.ts                  # TypeScript types mirroring RiskReportResponse
        ├── api/
        │   └── client.ts                  # Fetch client calling /api/v1/analyze/* & /health
        ├── modules/
        │   ├── link/
        │   │   └── LinkDetectorPanel.tsx  # Module 1 UI
        │   ├── email/
        │   │   └── EmailDetectorPanel.tsx # Module 2 UI
        │   └── opportunity/
        │       └── OpportunityPanel.tsx   # Module 3 UI
        ├── components/
        │   ├── RiskReportViewer.tsx       # Unified report display (status badge, findings, urls, limitations)
        │   ├── FindingsList.tsx           # Evidence strength & source attribution cards
        │   ├── UrlBreakdownList.tsx       # Redirect chain & DNS/TI summary per URL
        │   └── PrivacyNoticeBanner.tsx    # Explicit warning against pasting OTPs/passwords
        └── tests/
            └── report_viewer.test.tsx     # Frontend component tests
```

---

## 2. Structural Guarantees

1. **Single URL Scanner Location:** `backend/app/orchestrators/url_pipeline.py` is the **only** entry point that orchestrates Services 4, 5, 6, and 7 for URL scanning. `link_orchestrator.py`, `email_orchestrator.py`, and `opportunity_orchestrator.py` all delegate URL checks to it.
2. **Isolated Security Primitives:** SSRF protection (`ssrf_guard.py`) lives in one place and is injected into `RedirectAnalysisService` and `DomainDnsService` (company website checks) so no service can accidentally use raw `httpx.get()` or `urllib`.
3. **Zero Client-Side Secrets:** `extension/` communicates strictly with `backend/` over HTTPS and holds no threat-intel or AI keys.
4. **Shared Frontend Report Component:** All three extension module panels render their output through `RiskReportViewer.tsx`, guaranteeing consistent status, evidence strength, limitation, and recommendation visibility across the product.
