# inkSentry — Product Requirements Document (PRD)

**Document Status:** Phase 1 Architecture Deliverable  
**Product Name:** inkSentry  
**Version:** 1.0 (Architecture Baseline)

---

## 1. Product Vision

**inkSentry** is a digital safety platform designed to help students, job seekers, and everyday users detect suspicious links, fraudulent internship and job offers, fake recruiters, phishing attempts, and potentially malicious websites before they click, apply, pay, or share sensitive personal information.

Scams targeting job seekers and messaging-app users increasingly span multiple channels—WhatsApp messages, SMS alerts, emails appearing to come from well-known companies, and LinkedIn posts directing applicants to deceptive external forms. inkSentry addresses this by offering **three independent, purpose-built user-facing modules** powered by **one shared detection and risk-analysis engine**.

### Core Design Principles

1. **Evidence Over Guesswork:** Every risk status is backed by explicit, inspectable findings with evidence strength (`Strong`, `Moderate`, `Weak`), source attribution, and limitations.
2. **No False Guarantees:** A clean threat-intelligence lookup never means a link or offer is "guaranteed safe." Passing email authentication (SPF/DKIM/DMARC) never proves an internship offer is legitimate.
3. **Deterministic Policy Ownership:** AI assists with structured extraction and human-readable explanations, while deterministic rules and an evidence-based Risk Aggregation Engine own the final risk classification.
4. **Privacy & Consent First:** Users explicitly choose what to submit. No silent inbox reading, no unauthorized scraping, and no retention of raw sensitive text beyond request processing.
5. **No Automatic Interaction With Threats:** inkSentry never opens suspicious links in a user browser, downloads attachments, submits forms, sends emails, or contacts recruiters.

---

## 2. Target Users & Problem Statement

| Persona | Primary Pain Point | How inkSentry Helps |
|---|---|---|
| **University Student / Internship Seeker** | Receives unsolicited internship emails or sees attractive LinkedIn posts asking for "registration/training fees" or Google/external form submissions. | Evaluates recruiter identity, domain alignment, scam indicators (fees, guaranteed selection, urgency), and scans embedded application URLs. |
| **Messaging / Everyday User** | Receives shortened or lookalike URLs via WhatsApp, SMS, social media, or email claiming urgent account or delivery actions. | Normalizes URLs, uncovers redirect chains, flags Punycode/typosquatting, checks threat intelligence, and surfaces clear next steps. |
| **Security-Conscious Reviewer / Campus Career Cell** | Needs structured, explainable evidence before advising students whether an opportunity appears suspicious. | Produces transparent reports with findings, source references, limitations, and actionable recommendations. |

---

## 3. Product Scope: Three Independent Modules

All three modules operate independently from the user's perspective, while reusing a single shared backend detection pipeline (especially for URL extraction, normalization, threat intelligence, DNS/domain checks, redirect tracing, and risk aggregation).

### 3.1 Module 1 — Universal Fake Link Detector

**Purpose:** Detect suspicious or potentially malicious URLs received through any channel.

**Supported User Scenarios:**
- Suspicious link received via **WhatsApp**
- Suspicious link received via **SMS**
- Suspicious link received via **Gmail or other email clients**
- Suspicious link received via **social media posts/DMs or websites**
- Any URL manually copied and pasted by the user

**User Workflow:**
1. User copies a suspicious URL from any app or webpage.
2. User opens the inkSentry Chrome Extension (or web client), selects **Link Detector**, and pastes the URL.
3. User clicks **Analyze Link**.
4. Backend validates, normalizes, and analyzes the URL through the shared URL pipeline.
5. User receives a transparent risk report with status, findings, URL chain details, limitations, and recommended action.

**Core Capabilities:**
- Strict URL validation and canonical normalization (scheme, host, port, path, defanging support such as `hxxps://`).
- Known malicious URL/domain reputation lookups via pluggable threat-intelligence adapters.
- Phishing and suspicious domain pattern detection (excessive subdomains, credential-lure keywords, risky TLDs/free-hosting abuse patterns).
- Lookalike domain and typosquatting detection against high-value/targeted brands and common spoofing patterns.
- Punycode / Internationalized Domain Name (IDN) homograph checks (`xn--` labels, mixed-script detection).
- Safe, SSRF-hardened redirect chain inspection (detecting URL shorteners, open redirects, and cross-domain hops).
- Domain and DNS-based signals (DNS A/AAAA/MX/TXT/NS resolution, RDAP/WHOIS domain age where available).
- Evidence-based risk classification and actionable user guidance.

**Explicit Non-Requirements / Boundaries:**
- Must **not** require direct access to WhatsApp, SMS databases, or private messaging apps.

---

### 3.2 Module 2 — Email Internship Detector

**Purpose:** Detect potentially fraudulent internship and job offers received through email.

**User Workflow (MVP):**
1. User opens an internship or job-related email in their email client.
2. User copies the email text (sender, reply-to, subject, body, and optionally raw email headers) and submits it in the **Email Internship Detector** module.
3. inkSentry parses headers/fields, extracts claims and embedded URLs, scans all extracted URLs using the **shared URL scanner** (same pipeline as Module 1), runs deterministic scam-policy rules plus AI structured extraction, and aggregates evidence.
4. User receives an evidence-based internship risk report.

**Core Capabilities:**
- Sender email syntax validation and domain extraction.
- `From` vs. `Reply-To` (and `Return-Path` when headers are provided) mismatch detection.
- Claimed company name, internship role, and stipend/compensation extraction.
- Recruiter identity and domain affiliation verification (comparing sender email domain against claimed company domain / MX presence / public domain signals).
- Registration fee, security deposit, training kit, or upfront payment request detection.
- "Guaranteed selection", "no interview required", or unrealistic compensation claims detection.
- Urgency and psychological pressure tactics (e.g., "pay within 2 hours to lock your seat").
- Requests for OTPs, passwords, Aadhaar/SSN/bank details, or sensitive identity documents before verification.
- Application and tracking URL extraction from body text/HTML, analyzed automatically via the shared URL detection pipeline.
- Email authentication verification (`SPF`, `DKIM`, `DMARC`) when raw email headers / `Authentication-Results` are supplied by the user, plus DNS TXT lookups for SPF/DMARC policy presence on the sender domain.

**Critical Domain Rule:**
> Passing `SPF`, `DKIM`, and `DMARC` checks **never** proves an internship offer is genuine. Fraudulent actors routinely send scams from newly registered lookalike domains or compromised/free webmail accounts (`gmail.com`, `outlook.com`) that legitimately pass SPF/DKIM/DMARC for their own domain.

**MVP vs. Future Gmail Boundary:**
- **MVP:** User-submitted email content (pasted text + optional raw headers / `.eml` snippet).
- **Future:** Authorized Gmail integration via an isolated OAuth 2.0 (`gmail.readonly`, user-consented per-message fetch) adapter behind the Email Ingestion Boundary. Deep Gmail OAuth review/verification is explicitly **not** a blocker for MVP.

---

### 3.3 Module 3 — LinkedIn Internship Detector

**Purpose:** Analyze internship and job opportunities discovered on LinkedIn before the user applies externally or engages with the poster.

**User Workflow (MVP):**
1. User views an internship post or job listing on LinkedIn.
2. User copies the post text, optional recruiter/company profile details, and the application URL.
3. User submits these fields into the **LinkedIn Opportunity Detector** module.
4. inkSentry extracts structured claims, verifies company/application domain alignment, scans the application URL and any URLs inside the post via the **shared URL scanner**, checks for scam tactics, and outputs a structured risk report.

**Core Capabilities:**
- Company name, internship role, recruiter/poster name, and stipend/benefit claims extraction.
- Company website and official careers page verification where verifiable via safe domain/DNS/HTTPS checks.
- Application domain verification (e.g., comparing claimed company domain against external ATS platforms vs. generic Google Forms, Bitly shorteners, Telegram/WhatsApp invites, or unrelated lookalike domains).
- Suspicious external application URL detection via the shared URL scanner.
- Detection of registration fees, certificate fees, upfront payments, guaranteed selection claims, urgency/manipulation signals, and sensitive information requests (OTPs, bank details, ID uploads).

**Explicit Policy & Privacy Boundaries:**
- **No unauthorized LinkedIn scraping** and **no silent background feed scanning** (no automated DOM observers, no headless scraping bots, no session-cookie harvesting).
- MVP uses **explicit user-triggered text and URL submission**.
- Any future browser context convenience (e.g., pre-filling fields from the active tab when the user clicks the extension button) must strictly require explicit user action (`activeTab`), clear consent, and full compliance with platform Terms of Service.

---

## 4. Transparent Risk Classification System

Every analysis across all three modules maps evidence into one of five standardized statuses:

| Status | Meaning | When Assigned (Policy Summary) |
|---|---|---|
| `KNOWN MALICIOUS` | High-confidence malicious indicator confirmed by authoritative evidence. | Confirmed match in a reputable threat-intelligence feed (for the URL or final redirect target) or confirmed cryptographic/signature indicator of known malware/phishing infrastructure. |
| `HIGH RISK / SUSPICIOUS` | Multiple strong or corroborating risk signals indicate likely fraud or phishing. | Upfront registration/payment requests combined with job/internship claims, OTP/credential harvesting requests, confirmed typosquatting/IDN homograph spoofing of a targeted brand, severe `From`/`Reply-To` impersonation + suspicious URL, or multiple moderate scam signals. |
| `NEEDS VERIFICATION` | Mixed, unverified, or moderately concerning signals that cannot be confirmed safe or malicious automatically. | Free webmail used for a claimed corporate internship, unverified external form (`forms.gle`, link shortener) without payment demand, newly registered domain, missing company domain verification, or weak/ambiguous pressure language. |
| `NO KNOWN THREAT DETECTED` | Checks completed with no malicious or suspicious indicators observed. | All applicable checks succeeded, threat-intel returned no hit, DNS/domain/redirect checks are clean, and no deterministic scam rules fired. **Explicitly framed as absence of detected threat, not proof of safety.** |
| `UNABLE TO VERIFY` | Critical checks failed, timed out, or input lacked sufficient verifiable details. | Upstream network/DNS/threat-intel timeouts prevented minimum verification coverage, or input contained no inspectable URL/domain/headers to verify claims. |

### Mandatory Report Elements

Every report returned by inkSentry must contain:
1. `scan_id` — Unique identifier for traceability.
2. `input_type` — `"url"`, `"email"`, or `"opportunity"`.
3. `status` — One of the 5 statuses above.
4. `summary` — Concise, plain-language explanation grounded only in observed findings.
5. `claims` — Structured claims extracted from the submission (e.g., claimed company, role, stipend, sender domain, contact channel).
6. `findings` — Individual evidence items, each specifying `code`, `title`, `description`, `severity`, `evidence_strength` (`Strong` | `Moderate` | `Weak`), `source_type`, `source_reference`, and `checked_at`.
7. `urls` — Detailed per-URL analysis results from the shared URL scanner.
8. `limitations` — Explicit list of checks that could not run, were skipped, or cannot prove legitimacy (e.g., "Threat intelligence cannot detect brand-new zero-hour phishing links").
9. `recommended_action` — Clear, concrete safety guidance tailored to the findings.
10. `checked_at` — UTC ISO-8601 timestamp.

**Probability Prohibition:** inkSentry must **not** invent arbitrary numerical scam percentages (e.g., "94% scam") unless backed by a formally validated and calibrated statistical model. For MVP and until such calibration exists, risk communication relies strictly on the 5 statuses and `Strong` / `Moderate` / `Weak` evidence strengths.

---

## 5. MVP Boundaries & Out-of-Scope Items

| In Scope (MVP) | Out of Scope (Deferred / Future) |
|---|---|
| Chrome Extension (Manifest V3) with 3 module tabs | Automatic background scanning of WhatsApp, SMS, Gmail, or LinkedIn feeds |
| FastAPI Modular Monolith backend | Microservices / Kubernetes cluster orchestration |
| Shared 12-component detection & aggregation engine | Paid/enterprise SIEM integrations or multi-tenant SSO |
| User-pasted URL, Email text (+ optional headers), LinkedIn text + URL | Automated Gmail OAuth sync (boundary designed, implementation deferred) |
| Pluggable Threat Intel & AI adapters with deterministic fallback | Uncalibrated numerical "scam percentage" scores |
| Ephemeral processing of raw user text + SQLite local metadata/cache | Long-term storage of raw user emails or LinkedIn posts |
| SSRF-protected redirect & safe company-page verification | Headless browser rendering, JS execution, or automatic form/link interaction |
