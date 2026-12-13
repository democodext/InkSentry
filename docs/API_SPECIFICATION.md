# inkSentry — API Specification (v1)

**Document Status:** Phase 1 Architecture Deliverable  
**Base Path:** `/api/v1`  
**Content-Type:** `application/json; charset=utf-8`  
**Transport:** HTTPS (TLS 1.2+ in production; localhost HTTP permitted only for local development)

---

## 1. Common Design Conventions

- **Timestamps:** All timestamps use UTC ISO-8601 format (e.g., `2026-12-11T15:30:00Z`).
- **Identifiers:** `scan_id` is a server-generated UUIDv4 string (`"550e8400-e29b-41d4-a716-446655440000"`).
- **Payload Size Guards:** Requests exceeding global body limits (`128 KB`) or field-level character limits are rejected immediately with `413 Payload Too Large` or `422 Unprocessable Entity`.
- **Rate Limiting:** Default `30 requests/minute` per client IP (token bucket), returning `429 Too Many Requests` with `Retry-After` header.
- **Zero Raw Content Echo:** Responses never echo back raw email bodies or raw LinkedIn posts in `findings` or `urls` unless short, non-sensitive extracted claims/URLs are explicitly needed for transparency.

---

## 2. Shared Data Models

### 2.1 Enumerations

- **`RiskStatus`**:
  - `"KNOWN MALICIOUS"`
  - `"HIGH RISK / SUSPICIOUS"`
  - `"NEEDS VERIFICATION"`
  - `"NO KNOWN THREAT DETECTED"`
  - `"UNABLE TO VERIFY"`
- **`InputType`**:
  - `"url"` | `"email"` | `"opportunity"`
- **`Severity`**:
  - `"critical"` | `"high"` | `"medium"` | `"low"` | `"info"`
- **`EvidenceStrength`**:
  - `"Strong"` | `"Moderate"` | `"Weak"`
- **`SourceType`**:
  - `"threat_intel"` | `"dns_rdap"` | `"redirect_tracer"` | `"deterministic_rule"` | `"email_auth"` | `"ai_extractor"` | `"system_coverage"`

### 2.2 Unified Analysis Response Schema (`RiskReportResponse`)

All three analysis endpoints return this exact top-level contract:

```json
{
  "scan_id": "string (UUID)",
  "input_type": "url | email | opportunity",
  "status": "KNOWN MALICIOUS | HIGH RISK / SUSPICIOUS | NEEDS VERIFICATION | NO KNOWN THREAT DETECTED | UNABLE TO VERIFY",
  "summary": "string (plain-language evidence-grounded summary)",
  "claims": {
    "claimed_company": "string | null",
    "claimed_company_domain": "string | null",
    "role_title": "string | null",
    "stipend_or_salary": "string | null",
    "recruiter_name": "string | null",
    "sender_email": "string | null",
    "reply_to_email": "string | null",
    "contact_channels": ["string"],
    "requested_actions": ["string"],
    "source_platform": "string | null"
  },
  "findings": [
    {
      "code": "string (e.g., RULE_REGISTRATION_FEE, TI_PHISHING_MATCH)",
      "title": "string",
      "description": "string",
      "severity": "critical | high | medium | low | info",
      "evidence_strength": "Strong | Moderate | Weak",
      "source_type": "threat_intel | dns_rdap | redirect_tracer | deterministic_rule | email_auth | ai_extractor | system_coverage",
      "source_reference": "string (e.g., URLhaus, DNS TXT spf1, Rule:FEE_01)",
      "checked_at": "ISO-8601 UTC string"
    }
  ],
  "urls": [
    {
      "raw_url": "string",
      "normalized_url": "string | null",
      "registrable_domain": "string | null",
      "is_idn_punycode": "boolean",
      "redirect_chain": ["string"],
      "final_url": "string | null",
      "final_domain": "string | null",
      "threat_intel_hits": ["string"],
      "dns_resolved": "boolean",
      "domain_age_days": "integer | null",
      "url_status": "KNOWN MALICIOUS | HIGH RISK / SUSPICIOUS | NEEDS VERIFICATION | NO KNOWN THREAT DETECTED | UNABLE TO VERIFY",
      "finding_codes": ["string"]
    }
  ],
  "limitations": [
    "string"
  ],
  "recommended_action": "string",
  "checked_at": "ISO-8601 UTC string"
}
```

---

## 3. Endpoint Specifications

### 3.1 `POST /api/v1/analyze/url` (Module 1 — Universal Fake Link Detector)

Analyzes any single suspicious URL received via WhatsApp, SMS, email, social media, or manual copy-paste.

**Request Schema (`UrlAnalyzeRequest`):**

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `url` | `string` | Yes | `1..2048` chars, trimmed | Raw URL pasted by user (supports defanged forms like `hxxps://`). |
| `source_context` | `string` | No | Enum: `whatsapp`, `sms`, `email`, `social_media`, `web`, `other` | Optional user-selected origin label (never grants access to that app). |

**Example Request:**
```json
{
  "url": "https://amaz0n-intern-onboarding[.]example/verify",
  "source_context": "whatsapp"
}
```

**Example Response (`200 OK`):**
```json
{
  "scan_id": "a7f2b4b1-6e2b-47f4-95b3-78c2d8f01234",
  "input_type": "url",
  "status": "HIGH RISK / SUSPICIOUS",
  "summary": "The submitted URL uses a lookalike domain pattern resembling a known brand and was registered recently with unverified ownership.",
  "claims": {
    "claimed_company": null,
    "claimed_company_domain": null,
    "role_title": null,
    "stipend_or_salary": null,
    "recruiter_name": null,
    "sender_email": null,
    "reply_to_email": null,
    "contact_channels": [],
    "requested_actions": [],
    "source_platform": "whatsapp"
  },
  "findings": [
    {
      "code": "RULE_TYPOSQUAT_BRAND_LURE",
      "title": "Potential Brand Lookalike Domain",
      "description": "Domain 'amaz0n-intern-onboarding.example' visually mimics 'amazon' using character substitution ('0' for 'o') paired with internship lure keywords.",
      "severity": "high",
      "evidence_strength": "Strong",
      "source_type": "deterministic_rule",
      "source_reference": "Rule:TYPOSQUAT_01",
      "checked_at": "2026-12-11T15:30:01Z"
    }
  ],
  "urls": [
    {
      "raw_url": "https://amaz0n-intern-onboarding[.]example/verify",
      "normalized_url": "https://amaz0n-intern-onboarding.example/verify",
      "registrable_domain": "amaz0n-intern-onboarding.example",
      "is_idn_punycode": false,
      "redirect_chain": [
        "https://amaz0n-intern-onboarding.example/verify"
      ],
      "final_url": "https://amaz0n-intern-onboarding.example/verify",
      "final_domain": "amaz0n-intern-onboarding.example",
      "threat_intel_hits": [],
      "dns_resolved": true,
      "domain_age_days": 4,
      "url_status": "HIGH RISK / SUSPICIOUS",
      "finding_codes": ["RULE_TYPOSQUAT_BRAND_LURE", "RULE_NEWLY_REGISTERED_DOMAIN"]
    }
  ],
  "limitations": [
    "Threat-intelligence providers returned no match; zero-hour phishing domains often do not appear in public blocklists immediately."
  ],
  "recommended_action": "Do not open this link or enter credentials. Verify any offer directly through the official company careers website.",
  "checked_at": "2026-12-11T15:30:02Z"
}
```

---

### 3.2 `POST /api/v1/analyze/email` (Module 2 — Email Internship Detector)

Analyzes user-submitted internship/job email content and optional headers. Extracts URLs and scans them using the shared Module 1 URL pipeline.

**Request Schema (`EmailAnalyzeRequest`):**

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `sender_email` | `string` | No | Max `320` chars, valid email syntax if provided | Visible `From` address copied by user. |
| `reply_to_email` | `string` | No | Max `320` chars, valid email syntax if provided | Optional `Reply-To` address if visible. |
| `subject` | `string` | Yes | `1..500` chars | Email subject line. |
| `body_text` | `string` | Yes | `1..50000` chars | Plain or HTML email body submitted by user. |
| `raw_headers` | `string` | No | Max `32768` chars | Optional raw email headers (`Authentication-Results`, `Received`, `DKIM-Signature`, `Return-Path`, `From`, `Reply-To`). |

**Validation Rule:** At least `sender_email` or `raw_headers` is recommended; if neither is supplied, analysis proceeds with an explicit limitation noting header verification was unavailable.

**Example Request:**
```json
{
  "sender_email": "hr-team@talent-global-interns.example",
  "reply_to_email": "recruiters.desk99@gmail.com",
  "subject": "CONGRATULATIONS! Immediate Software Intern Offer - Confirm Within 4 Hours",
  "body_text": "Dear Candidate, You have been selected directly with guaranteed placement at Acme Corp with Rs 45,000 stipend. Pay refundable Rs 1,499 registration fee at https://bit.ly/3example and reply with your OTP and bank details.",
  "raw_headers": null
}
```

**Response (`200 OK`):** Returns `RiskReportResponse` with `input_type: "email"`, `claims` populated (`claimed_company`, `role_title`, `stipend_or_salary`, `sender_email`, `reply_to_email`), `findings` covering `From`/`Reply-To` mismatch, registration fee detection, guaranteed selection, urgency, OTP/bank info request, email header limitations, and `urls` populated with the shared URL scan of `https://bit.ly/3example`.

---

### 3.3 `POST /api/v1/analyze/opportunity` (Module 3 — LinkedIn Internship Detector)

Analyzes user-submitted LinkedIn internship/job post text and application URL. Extracts and scans all URLs via the shared Module 1 URL pipeline and checks company/application domain alignment.

**Request Schema (`OpportunityAnalyzeRequest`):**

| Field | Type | Required | Constraints | Description |
|---|---|---|---|---|
| `platform` | `string` | No | Default `"linkedin"` (`linkedin` \| `other`) | Opportunity source platform. |
| `post_text` | `string` | Yes | `10..30000` chars | Copied LinkedIn post or job description text. |
| `application_url` | `string` | No | Max `2048` chars | Explicit application link copied by user. |
| `claimed_company` | `string` | No | Max `200` chars | Optional company name entered by user. |
| `company_website` | `string` | No | Max `2048` chars | Optional official company URL if known or shown on profile. |
| `recruiter_name` | `string` | No | Max `200` chars | Optional poster/recruiter display name. |
| `recruiter_headline` | `string` | No | Max `300` chars | Optional poster headline/role context. |

**Response (`200 OK`):** Returns `RiskReportResponse` with `input_type: "opportunity"`, extracted claims, company website / careers page verification findings (where verifiable), application-domain alignment findings, scam-rule findings, and `urls` analyzed through the shared URL pipeline.

---

### 3.4 `POST /api/v1/analyze/document` (Universal Document & Image Deep Intelligence)

Accepts `multipart/form-data` (`file`, `consent_granted=true`) up to `INKSENTRY_MAX_DOCUMENT_BYTES` (default `5 MB`) for `.pdf`, `.jpg`, `.jpeg`, `.png`, `.docx`, or `.txt`.

**Backward-Compatible Extensions to `RiskReportResponse`:**
- **`document_analysis` (`DocumentAnalysisDTO`):** `filename`, `document_type` (`pdf | txt | docx | jpg | jpeg | png`), `file_size_bytes`, `page_count`, `extracted_chars`, `extraction_coverage` (`full | partial | empty`), `ocr_performed`, `ocr_provider`, `ocr_coverage` (`not_needed | full | partial | unavailable | failed`), `ocr_confidence`, `extracted_urls_count`, `qr_contents`, `page_coverage`, `warnings`.
- **`document_verification` (`DocumentVerificationDTO`):** `verification_status` (`VERIFIED | PARTIALLY VERIFIED | SUSPICIOUS | UNABLE TO VERIFY`), `company_verification`, `issuer_verification`, `certificate_verification`, `extracted_claims` (`organization`, `issuer`, `document`, `provenance`), `verification_questions` (7 independent verification dimensions), `research_summary` (`provider`, `live_research_enabled`, `live_research_status`, `queries_executed`, `queries_budget`, `official_sources_checked`, `independent_sources_checked`, `status_reason`), `evidence` (`DocumentEvidenceItemDTO[]` with `source_url` & `retrieved_at`), `verified_claims`, `contradictions`, `unresolved_claims`, `unavailable_checks`, `research_coverage`, `limitations`, `checked_at`.

---

### 3.5 `GET /api/v1/health`

Reports service liveness and non-sensitive adapter readiness (never reveals secrets or internal URLs).

**Response (`200 OK`):**
```json
{
  "status": "ok",
  "service": "inksentry-api",
  "version": "1.0.0",
  "timestamp": "2026-12-11T15:30:00Z",
  "components": {
    "database": "ready",
    "threat_intel": {
      "configured_providers": 1,
      "mode": "enabled"
    },
    "ai_extraction": {
      "provider": "gemini",
      "fallback_mode": "deterministic_ready"
    }
  }
}
```

---

## 4. Standardized Error Handling

All `4xx` and `5xx` responses return a consistent JSON envelope (`ErrorResponse`) without stack traces, raw SQL errors, or internal host details:

```json
{
  "error": {
    "code": "PAYLOAD_TOO_LARGE",
    "message": "Field 'body_text' exceeds maximum allowed length of 50000 characters.",
    "correlation_id": "req-91d4f2a8c3b1",
    "details": [
      {
        "field": "body_text",
        "issue": "max_length_exceeded"
      }
    ]
  }
}
```

| HTTP Status | Error Code | Trigger |
|---|---|---|
| `400 Bad Request` | `INVALID_JSON` | Malformed JSON body. |
| `413 Payload Too Large` | `PAYLOAD_TOO_LARGE` | Request body exceeds `128 KB` limit. |
| `422 Unprocessable Entity` | `VALIDATION_ERROR` | Missing required fields, invalid types, or field length bounds exceeded. |
| `429 Too Many Requests` | `RATE_LIMIT_EXCEEDED` | Client exceeded request quota; includes `Retry-After`. |
| `500 Internal Server Error` | `INTERNAL_ERROR` | Unhandled server exception; logged internally with `correlation_id`. |
| `503 Service Unavailable` | `DEPENDENCY_UNAVAILABLE` | Local SQLite DB lock or critical startup failure. |
