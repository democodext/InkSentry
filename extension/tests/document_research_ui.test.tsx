import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/popup/App";
import { InkSentryApiClient } from "../src/services/api-client";
import { ScanService } from "../src/services/scan-service";
import type { HealthResponse, RiskReportResponse } from "../src/types/api";

afterEach(() => {
  cleanup();
  delete (globalThis as { chrome?: unknown }).chrome;
});

const MOCK_HEALTH: HealthResponse = {
  status: "ok",
  service: "inksentry-api",
  version: "1.0.0",
  timestamp: "2026-12-13T00:00:00Z",
  components: {
    database: "ready",
    threat_intel: { configured_providers: 0, mode: "disabled" },
    ai_extraction: { provider: "none", fallback_mode: "deterministic_ready" },
  },
};

const DOC_VERIFIED_REPORT: RiskReportResponse = {
  scan_id: "55555555-5555-4555-8555-555555555555",
  input_type: "text",
  context_category: "internship_opportunity",
  status: "NO KNOWN THREAT DETECTED",
  summary: "Authoritative public records corroborated key claims for Acme Software Private Limited.",
  claims: {
    claimed_company: "Acme Software Private Limited",
    claimed_company_domain: "acmelabs.example",
    role_title: "Backend Intern",
    stipend_or_salary: null,
    recruiter_name: null,
    sender_email: null,
    reply_to_email: null,
    contact_channels: [],
    requested_actions: [],
    source_platform: "png",
  },
  document_analysis: {
    filename: "cert.png",
    document_type: "png",
    file_size_bytes: 24576,
    page_count: 1,
    extracted_chars: 320,
    extraction_coverage: "full",
    ocr_performed: true,
    ocr_provider: "tesseract",
    ocr_coverage: "full",
    ocr_confidence: 0.94,
    extracted_urls_count: 1,
    qr_contents: ["https://verify.acmelabs.example/cert/CERT-9981"],
    warnings: [],
  },
  document_verification: {
    verification_status: "VERIFIED",
    company_verification: "CORROBORATED",
    issuer_verification: "CORROBORATED",
    certificate_verification: "CORROBORATED",
    extracted_claims: {
      organization: {
        claimed_company_name: "Acme Software Private Limited",
        legal_company_name: "Acme Software Private Limited",
        company_domain: "acmelabs.example",
        company_registration_number: "U72900KA2020PTC123456",
        country: "India",
      },
      issuer: {
        certificate_issuer: "Registrar Office",
        issuer_domain: "acmelabs.example",
        issuer_designation: "Authorized Signatory",
        accreditation_or_licensing_body: "AICTE",
      },
      document: {
        document_type: "certificate",
        certificate_or_reference_id: "CERT-9981",
        issue_date: "01 Jan 2026",
        expiry_date: "01 Jan 2030",
        signature_claims: ["Signed by Registrar"],
        qr_code_contents: ["https://verify.acmelabs.example/cert/CERT-9981"],
        embedded_urls: ["https://verify.acmelabs.example/cert/CERT-9981"],
      },
      provenance: [],
      pii_redacted_count: 0,
      prompt_injection_signals: [],
    },
    verification_questions: [
      {
        dimension: "organization_exists",
        question: "Does the claimed organization exist?",
        status: "verified",
        summary: "Public records corroborate Acme Software Private Limited.",
        source_urls: ["https://www.mca.gov.in/mcafoportal/company/U72900KA2020PTC123456"],
        limitations: [],
      },
      {
        dimension: "certificate_id_exists",
        question: "Does the certificate or reference ID exist?",
        status: "verified",
        summary: "Certificate ID CERT-9981 matched official portal record.",
        source_urls: [],
        limitations: [],
      },
    ],
    research_summary: {
      provider: "tavily",
      live_research_enabled: true,
      live_research_status: "completed",
      queries_executed: 3,
      queries_budget: 4,
      official_sources_checked: 1,
      independent_sources_checked: 1,
      cache_hits: 0,
      status_reason: "Completed 3/4 bounded research queries.",
    },
    evidence: [
      {
        evidence_id: "ev-1",
        claim_id: "organization_registration",
        source_type: "official_primary",
        source_name: "MCA Company Master Data",
        source_url: "https://www.mca.gov.in/mcafoportal/company/U72900KA2020PTC123456",
        retrieved_at: "2026-12-13T07:00:00Z",
        extracted_fact: "CIN U72900KA2020PTC123456 Active",
        matched_claim: "organization_registration",
        relationship: "supports",
        authority_level: "authoritative",
        confidence: "high",
        limitations: [],
        retrieval_status: "completed",
      },
    ],
    verified_claims: ["Organization existence corroborated."],
    contradictions: [],
    unresolved_claims: [],
    unavailable_checks: [],
    research_coverage: [],
    limitations: [],
    checked_at: "2026-12-13T07:00:00Z",
  },
  findings: [],
  urls: [],
  checks_performed: ["document_validation", "document_ocr", "live_web_research"],
  checks_not_performed: [],
  confidence_limitations: [],
  recommended_action: "Completed checks found supporting records.",
  checked_at: "2026-12-13T07:00:00Z",
};

describe("Document Deep Intelligence Upload & Verification UI", () => {
  it("supports PDF, JPG, JPEG, PNG, DOCX, TXT upload and renders verification evidence", async () => {
    const mockApi = {
      checkHealth: vi.fn().mockResolvedValue(MOCK_HEALTH),
      getGmailStatus: vi.fn().mockResolvedValue({
        configured: false,
        connected: false,
        account_email: null,
        scope: null,
        permissions_summary: "Read-only",
        oauth_setup_required: true,
      }),
      analyzeDocument: vi.fn().mockResolvedValue(DOC_VERIFIED_REPORT),
    } as unknown as InkSentryApiClient;

    const mockScan = new ScanService(mockApi, async () => ({
      pageUrl: "https://example.org",
      pageTitle: "Example",
      textContent: "Hello",
      extractedLinks: [],
      detectedContext: "website",
      textLength: 5,
      textTruncated: false,
    }));

    render(<App apiClientOverride={mockApi} scanServiceOverride={mockScan} />);

    await waitFor(() => {
      expect(screen.getByTestId("open-other-inputs-btn")).toBeTruthy();
    });

    fireEvent.click(screen.getByTestId("open-other-inputs-btn"));
    const input = screen.getByLabelText(/Upload Document or Image/i) as HTMLInputElement;
    expect(input.accept).toContain(".jpg");
    expect(input.accept).toContain(".png");
    expect(input.accept).toContain(".docx");

    // Reject unsupported extension cleanly before calling backend
    const badFile = new File(["binary"], "malware.exe", { type: "application/octet-stream" });
    fireEvent.change(input, { target: { files: [badFile] } });
    await waitFor(() => {
      expect(screen.getByText(/Unsupported file format/i)).toBeTruthy();
    });
    expect(mockApi.analyzeDocument).not.toHaveBeenCalled();

    // Upload valid PNG file
    const validPng = new File(["pngbytes"], "cert.png", { type: "image/png" });
    fireEvent.change(input, { target: { files: [validPng] } });

    await waitFor(() => {
      expect(screen.getByTestId("doc-summary-line")).toBeTruthy();
    });
    expect(screen.getByTestId("doc-summary-line").textContent).toContain("cert.png");
    expect(screen.getByTestId("doc-summary-line").textContent).toContain("VERIFIED");

    // Expand full evidence view
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    await waitFor(() => {
      expect(screen.getByTestId("document-verification-section")).toBeTruthy();
    });

    expect(screen.getByTestId("doc-overview-card").textContent).toContain("94% confidence");
    expect(screen.getByTestId("doc-claims-card").textContent).toContain("U72900KA2020PTC123456");
    expect(screen.getByTestId("doc-claims-card").textContent).toContain("CERT-9981");
    expect(screen.getByTestId("doc-live-research-card").textContent).toContain("3/4 queries");
    expect(screen.getByTestId("doc-questions-card").textContent).toContain(
      "Does the claimed organization exist?",
    );
    const link = screen.getByRole("link", {
      name: /mca\.gov\.in\/mcafoportal\/company\/U72900KA2020PTC123456/i,
    });
    expect(link.getAttribute("rel")).toBe("noopener noreferrer");
    expect(link.getAttribute("target")).toBe("_blank");
  });
});
