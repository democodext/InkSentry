# inkSentry — Architecture Diagrams

**Document Status:** Phase 1 Architecture Deliverable  
All diagrams reflect the Modular Monolith MVP design, shared 12-service detection engine, and SSRF-hardened external boundaries.

---

## 1. High-Level System Architecture

```mermaid
flowchart TB
    subgraph Client["Chrome Extension (Manifest V3 - React + TypeScript + Vite)"]
        UI1["Module 1 UI: Universal Link Detector"]
        UI2["Module 2 UI: Email Internship Detector"]
        UI3["Module 3 UI: LinkedIn Opportunity Detector"]
        ReportUI["Shared Risk Report Viewer"]
        LocalStore["chrome.storage.local (Settings & Local History Only)"]
    end

    subgraph Future["Future Consent-Driven Boundaries (Post-MVP)"]
        GmailFuture["Authorized Gmail OAuth Adapter (gmail.readonly)"]
        ActiveTabFuture["User-Clicked activeTab Prefill"]
    end

    subgraph Backend["inkSentry Backend (Python + FastAPI Modular Monolith)"]
        Gateway["API Router + Rate Limiter + Size Limits (/api/v1/*)"]
        Orchestrators["Module Orchestrators (Link / Email / Opportunity)"]
        SharedEngine["Shared 12-Service Detection & Risk Aggregation Engine"]
        DB[("SQLite (MVP) / PostgreSQL (Prod): Metadata & TTL Cache")]
    end

    subgraph External["External Dependencies (Behind Ports & SSRF Guards)"]
        ThreatIntel["Threat Intelligence Providers (Web Risk / URLhaus / etc.)"]
        DNS["DNS Resolvers & RDAP HTTPS Endpoints"]
        TargetWeb["External URLs (SSRF-Safe Redirect & Header Check Only)"]
        AIProvider["Provider-Independent AI Adapter (Structured JSON)"]
    end

    UI1 --> Gateway
    UI2 --> Gateway
    UI3 --> Gateway
    ActiveTabFuture -.-> UI3
    GmailFuture -.-> Gateway

    Gateway --> Orchestrators
    Orchestrators --> SharedEngine
    Orchestrators --> ReportUI
    SharedEngine --> DB

    SharedEngine --> ThreatIntel
    SharedEngine --> DNS
    SharedEngine --> TargetWeb
    SharedEngine --> AIProvider
```

---

## 2. Detailed Backend Architecture (Modular Monolith & 12 Shared Services)

```mermaid
flowchart LR
    subgraph API["API Layer (FastAPI)"]
        EP1["POST /api/v1/analyze/url"]
        EP2["POST /api/v1/analyze/email"]
        EP3["POST /api/v1/analyze/opportunity"]
        EP4["GET /api/v1/health"]
    end

    subgraph Orch["Module Orchestrators"]
        O1["LinkAnalysisOrchestrator"]
        O2["EmailAnalysisOrchestrator"]
        O3["OpportunityAnalysisOrchestrator"]
    end

    subgraph Prep["1-3: Input & Extraction Services"]
        S1["1. Input Validation Service"]
        S2["2. Email & Opportunity Extraction Service"]
        S3["3. URL Extraction Service"]
    end

    subgraph UrlPipe["Shared URL Scanning Pipeline (4-7)"]
        S4["4. URL Normalization Service"]
        S5["5. Threat Intelligence Service"]
        S6["6. Domain & DNS Analysis Service"]
        S7["7. Redirect Analysis Service (SSRF-Hardened)"]
    end

    subgraph Analysis["8-12: Rules, AI, Evidence & Reporting"]
        S9["9. AI Structured Extraction Service (Sandboxed)"]
        S8["8. Deterministic Rules Engine"]
        S10["10. Evidence Collection Service"]
        S11["11. Risk Aggregation Engine"]
        S12["12. Report Generation Service"]
    end

    EP1 --> O1
    EP2 --> O2
    EP3 --> O3

    O1 --> S1 --> S4
    O2 --> S1 --> S2 --> S3 --> S4
    O3 --> S1 --> S2 --> S3 --> S4

    S4 --> S5
    S4 --> S6
    S4 --> S7

    S2 --> S9
    S5 --> S8
    S6 --> S8
    S7 --> S8
    S9 --> S8

    S5 --> S10
    S6 --> S10
    S7 --> S10
    S8 --> S10
    S9 --> S10

    S10 --> S11 --> S12
```

---

## 3. Universal Link Scanning Workflow (Module 1 & Shared URL Pipeline)

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Ext as Chrome Extension (Link UI)
    participant API as FastAPI Gateway
    participant Val as 1. Input Validation
    participant Norm as 4. URL Normalization
    participant TI as 5. Threat Intel Service
    participant DNS as 6. Domain & DNS Service
    participant Redir as 7. Redirect Service (SSRF Guard)
    participant Rules as 8. Deterministic Rules
    participant Agg as 10-12. Evidence, Aggregator & Report

    User->>Ext: Pastes suspicious URL (WhatsApp/SMS/Web)
    Ext->>API: POST /api/v1/analyze/url
    API->>Val: Validate length, UTF-8, non-empty
    Val->>Norm: Refang, parse RFC 3986, IDN/Punycode check
    alt Unsupported scheme (e.g. javascript:, file:)
        Norm-->>Agg: Emit Strong invalid/dangerous scheme finding
    else Valid HTTP/HTTPS URL
        par Concurrent URL Checks
            Norm->>TI: Lookup normalized URL & host (cached)
            Norm->>DNS: Query A/AAAA/MX/TXT & RDAP domain age
            Norm->>Redir: Step redirects (max 5 hops, block private IPs)
        end
        TI-->>Rules: Reputation results
        DNS-->>Rules: DNS & domain age signals
        Redir-->>Rules: Redirect chain & final host
        Norm-->>Rules: Punycode/typosquatting/URL pattern features
    end
    Rules->>Agg: Findings + Evidence Strengths + Coverage Telemetry
    Agg-->>API: Unified RiskReport JSON
    API-->>Ext: 200 OK (Status, Findings, Limitations, Action)
```

---

## 4. Email Internship Analysis Workflow (Module 2)

```mermaid
flowchart TD
    Start["User Submits Email Content + Optional Raw Headers"] --> Val["1. Input Validation Service"]
    Val --> Extract["2. Email & Opportunity Extraction Service"]
    Extract --> Headers["Check From vs Reply-To, Return-Path, Auth Headers"]
    Extract --> Urls["3. URL Extraction Service (Body + HTML links)"]

    Urls -->|"Reuses Module 1 Pipeline"| UrlScan["Shared URL Scanner (Services 4-7)"]
    Headers --> DnsAuth["6. Domain & DNS Service (Sender MX, SPF/DMARC TXT)"]
    Extract --> AI["9. AI Structured Extraction (Claimed Company, Role, Stipend, Subtle Lures)"]

    Extract --> Rules["8. Deterministic Rules Engine"]
    UrlScan --> Rules
    DnsAuth --> Rules
    AI -->|"Validated JSON Claims Only"| Rules

    Rules --> PolicyNote["Policy Guard: Passing SPF/DKIM/DMARC != Genuine Offer"]
    PolicyNote --> Evidence["10. Evidence Collection Service"]
    Evidence --> Agg["11. Risk Aggregation Engine"]
    Agg --> Report["12. Report Generation Service (Discards Raw Email Text)"]
```

---

## 5. LinkedIn Internship Analysis Workflow (Module 3)

```mermaid
flowchart TD
    Start["User Submits Copied LinkedIn Post + Application URL"] --> Val["1. Input Validation Service"]
    Val --> Extract["2. Email & Opportunity Extraction Service"]
    Extract --> AI["9. AI Structured Extraction (Company, Role, Recruiter, Stipend)"]
    Extract --> Urls["3. URL Extraction Service (Explicit App URL + Post URLs)"]

    Urls -->|"Reuses Module 1 Pipeline"| UrlScan["Shared URL Scanner (Services 4-7)"]
    AI --> CompanyCheck["6. Domain & DNS + 7. Safe Careers Page Verification"]
    UrlScan --> DomainAlign["Compare Application Domain vs Claimed Company / Known ATS"]

    DomainAlign --> Rules["8. Deterministic Rules Engine (Fees, Guaranteed Selection, Urgency, Sensitive Info)"]
    CompanyCheck --> Rules
    UrlScan --> Rules

    Rules --> Evidence["10. Evidence Collection Service"]
    Evidence --> Agg["11. Risk Aggregation Engine"]
    Agg --> Report["12. Report Generation Service (Discards Raw Post Text)"]
```

---

## 6. Risk Aggregation Decision Workflow

```mermaid
flowchart TD
    Collect["10. Evidence Collection Service: All Findings + Coverage Telemetry"] --> C1{"Any Strong Threat Intel Malicious Match?"}
    C1 -->|Yes| S1["STATUS: KNOWN MALICIOUS"]
    C1 -->|No| C2{"Any Strong Scam/Spoof Rule OR >=2 Moderate Findings?"}
    C2 -->|Yes| S2["STATUS: HIGH RISK / SUSPICIOUS"]
    C2 -->|No| C3{"1 Moderate Finding OR >=2 Weak Findings?"}
    C3 -->|Yes| S3["STATUS: NEEDS VERIFICATION"]
    C3 -->|No| C4{"Core Checks Failed / Timed Out / No Verifiable Signals?"}
    C4 -->|Yes| S4["STATUS: UNABLE TO VERIFY"]
    C4 -->|No| S5["STATUS: NO KNOWN THREAT DETECTED (With Explicit Limitations)"]

    S1 --> Out["12. Report Generation + AI Grounded Summary (No Status Override)"]
    S2 --> Out
    S3 --> Out
    S4 --> Out
    S5 --> Out
```
