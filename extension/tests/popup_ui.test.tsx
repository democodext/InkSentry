import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../src/popup/App";
import { InkSentryApiClient } from "../src/services/api-client";
import { ScanService } from "../src/services/scan-service";
import type { HealthResponse, RiskReportResponse } from "../src/types/api";
import { DEFAULT_EXTENSION_SETTINGS } from "../src/types/scan";

afterEach(() => {
  cleanup();
  delete (globalThis as { chrome?: unknown }).chrome;
});

const MOCK_HEALTH: HealthResponse = {
  status: "ok",
  service: "inksentry-api",
  version: "1.0.0",
  timestamp: "2026-12-12T00:00:00Z",
  components: {
    database: "ready",
    threat_intel: { configured_providers: 0, mode: "disabled" },
    ai_extraction: { provider: "none", fallback_mode: "deterministic_ready" },
  },
};

const MOCK_REPORT: RiskReportResponse = {
  scan_id: "22222222-2222-4222-8222-222222222222",
  input_type: "url",
  context_category: "url",
  status: "NO KNOWN THREAT DETECTED",
  summary: "No known threat detected within completed checks.",
  claims: {
    claimed_company: null,
    claimed_company_domain: null,
    role_title: null,
    stipend_or_salary: null,
    recruiter_name: null,
    sender_email: null,
    reply_to_email: null,
    contact_channels: [],
    requested_actions: [],
    source_platform: "web",
  },
  findings: [],
  urls: [
    {
      raw_url: "https://example.org/careers",
      normalized_url: "https://example.org/careers",
      registrable_domain: "example.org",
      is_idn_punycode: false,
      redirect_chain: ["https://example.org/careers"],
      final_url: "https://example.org/careers",
      final_domain: "example.org",
      threat_intel_hits: [],
      dns_resolved: true,
      domain_age_days: 1200,
      url_status: "NO KNOWN THREAT DETECTED",
      finding_codes: [],
    },
  ],
  checks_performed: ["url_normalization", "dns_lookup"],
  checks_not_performed: ["threat_intelligence (unconfigured)"],
  confidence_limitations: ["No threat matched; this is not a guarantee of safety."],
  recommended_action: "Confirm official company domains independently.",
  checked_at: "2026-12-12T00:00:00Z",
};

const MOCK_OPPORTUNITY_REPORT: RiskReportResponse = {
  ...MOCK_REPORT,
  input_type: "page",
  context_category: "internship_opportunity",
  status: "HIGH RISK / SUSPICIOUS",
  summary: "High-risk recruitment indicators detected.",
  classification: {
    category: "internship_opportunity",
    confidence: "high",
    is_recruitment_related: true,
    communication_style: "web_page",
    contains_application_link: true,
    reasons: ["Matched internship keywords"],
    method: "deterministic",
  },
  claims: {
    ...MOCK_REPORT.claims,
    claimed_company: "Acme Corp",
    role_title: "Software Intern",
    stipend_or_salary: "Rs 30,000/month",
    sender_email: "hr@gmail.com",
    financial_requests: ["registration_fee"],
  },
  company_verification: {
    status: "CORROBORATED",
    claimed_company: "Acme Corp",
    official_website: "https://acmecorp.example/",
    careers_page_url: "https://acmecorp.example/careers",
    verified_claims: ["Corporate domain 'acmecorp.example' resolves in DNS."],
    unverified_claims: [],
    contradictions: [],
    sources_checked: ["dns:acmecorp.example"],
    sources_unavailable: [],
    limitations: ["Website existence does not prove recruiter authorization."],
  },
  recruiter_verification: {
    status: "UNVERIFIED",
    recruiter_name: null,
    recruiter_email: "hr@gmail.com",
    recruiter_domain: "gmail.com",
    reasons: ["Recruiter email uses public webmail domain 'gmail.com'."],
    sources_checked: ["webmail_domain_check"],
    sources_unavailable: [],
    limitations: [],
  },
};

describe("Popup UI rendering & interactions", () => {
  it("keeps AI analysis opt-in unchecked by default and persists the preference", async () => {
    const set = vi.fn(async () => undefined);
    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        local: {
          get: vi.fn(async (key: string) => ({ [key]: [] })),
          set,
          remove: vi.fn(async () => undefined),
        },
      },
    };
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(MOCK_HEALTH), { status: 200 }));
    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);

    render(
      <App
        initialSettings={DEFAULT_EXTENSION_SETTINGS}
        apiClientOverride={client}
      />,
    );

    const checkbox = screen.getByRole("checkbox", {
      name: "Allow AI analysis (sends scrubbed text to the AI provider)",
    }) as HTMLInputElement;
    expect(checkbox.checked).toBe(false);
    fireEvent.click(checkbox);

    await waitFor(() => {
      expect(set).toHaveBeenCalledWith({
        inksentry_settings: {
          ...DEFAULT_EXTENSION_SETTINGS,
          aiConsent: true,
        },
      });
    });
  });

  it("renders branding, backend readiness, and displays NO KNOWN THREAT DETECTED without a green SAFE label", async () => {
    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(MOCK_REPORT), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    await waitFor(() => {
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
    });
    expect(screen.getByTestId("security-pipeline-diagram")).toBeTruthy();

    const input = screen.getByLabelText(/Suspicious URL/i);
    fireEvent.change(input, { target: { value: "https://example.org/careers" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });

    const badge = screen.getByTestId("risk-status-badge");
    expect(badge.textContent).toBe("NO KNOWN THREAT DETECTED");
    expect(screen.getByTestId("summary-source")).toBeTruthy();
    expect(screen.getByTestId("main-explanation").textContent).toMatch(/does not guarantee safety/i);
    expect(screen.getByTestId("recommended-action")).toBeTruthy();
    expect(screen.getByTestId("risk-breakdown-grid")).toBeTruthy();
    expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();

    // Initial summary screen must NOT show DNS info, rule codes, scan IDs, or technical details
    expect(screen.queryByTestId("evidence-view")).toBeNull();
    expect(screen.queryByTestId("technical-details-panel")).toBeNull();
    expect(screen.queryByText("url_normalization")).toBeNull();
    expect(screen.queryByText(/scan_id:/i)).toBeNull();

    // Navigate to dedicated Evidence View -> expand technical details -> navigate Back to Summary
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    expect(screen.getByTestId("evidence-view")).toBeTruthy();
    expect(screen.getByTestId("evidence-urls-section")).toBeTruthy();
    expect(screen.queryByTestId("technical-details-panel")).toBeNull();

    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.getByTestId("technical-details-panel")).toBeTruthy();
    expect(screen.getByText("url_normalization")).toBeTruthy();
    expect(screen.getByText("threat_intelligence (unconfigured)")).toBeTruthy();

    fireEvent.click(screen.getByTestId("back-to-summary-btn"));
    expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    expect(screen.queryByTestId("evidence-view")).toBeNull();
  });

  it("executes Scan This Page and displays Stage 3 company, recruiter, and claims panels", async () => {
    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [
          { id: 42, title: "Acme Internships", url: "https://example.org/careers" },
        ]),
      },
      runtime: { lastError: undefined },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      expect(JSON.parse(String(init?.body)).ai_consent).toBe(true);
      return new Response(JSON.stringify(MOCK_OPPORTUNITY_REPORT), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    const scanService = new ScanService(
      client,
      async () => ({
        pageUrl: "https://example.org/careers",
        pageTitle: "Acme Internships",
        textContent: "Summer Internship stipend 30000",
        textLength: 31,
        textTruncated: false,
        extractedLinks: [{ url: "https://apply.external.example/form", anchor_text: "Apply" }],
        detectedContext: "internship_opportunity",
      }),
      true,
    );

    render(<App apiClientOverride={client} scanServiceOverride={scanService} />);

    await waitFor(() => {
      expect(screen.getByText("Acme Internships")).toBeTruthy();
    });

    fireEvent.click(screen.getByRole("button", { name: "Scan This Page" }));

    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });

    expect(screen.getByTestId("summary-source").textContent).toContain("Acme Internships");
    expect(screen.getByTestId("summary-source").textContent).toContain("example.org");
    expect(screen.queryByTestId("technical-details-panel")).toBeNull();

    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    expect(screen.getByTestId("evidence-view")).toBeTruthy();
    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.getByTestId("opportunity-claims-card")).toBeTruthy();
    expect(screen.getByTestId("company-verification-card")).toBeTruthy();
    expect(screen.getByTestId("recruiter-verification-card")).toBeTruthy();
    expect(screen.getByText(/Financial requests: registration fee/i)).toBeTruthy();
  });

  it("executes Stage 3 Manual Scan on non-URL recruitment text", async () => {
    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(MOCK_OPPORTUNITY_REPORT), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(
      <App
        initialSettings={{ ...DEFAULT_EXTENSION_SETTINGS, aiConsent: true }}
        apiClientOverride={client}
      />,
    );

    fireEvent.click(screen.getByTestId("open-other-inputs-btn"));
    fireEvent.click(screen.getByRole("tab", { name: "Paste Message" }));
    const textarea = screen.getByLabelText(/Paste URL, WhatsApp\/LinkedIn DM, or Job Description/i);
    fireEvent.change(textarea, {
      target: { value: "Pay Rs 1500 registration fee at https://bit.ly/scam123 immediately!" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Analyze Submission" }));

    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });
    expect(screen.getByTestId("risk-status-badge").textContent).toBe("HIGH RISK / SUSPICIOUS");
  });

  it("surfaces authentication failure and Settings guidance when backend returns 401", async () => {
    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(
        JSON.stringify({
          error: { code: "UNAUTHORIZED", message: "Missing token", correlation_id: "r1", details: [] },
        }),
        { status: 401 },
      );
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    const input = screen.getByLabelText(/Suspicious URL/i);
    fireEvent.change(input, { target: { value: "https://example.org/" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("error-banner").textContent).toMatch(/Authentication failed/i);
    });
    expect(screen.getByRole("button", { name: "Open Settings to Configure Token" })).toBeTruthy();
  });

  it("renders Communication Security tab with Gmail status, email auth, and PDF upload", async () => {
    const emailReport: RiskReportResponse = {
      ...MOCK_OPPORTUNITY_REPORT,
      input_type: "email",
      context_category: "email",
      email_auth: {
        spf_header_result: "pass",
        dkim_header_result: "fail",
        dmarc_header_result: "pass",
        dkim_signature_present: true,
        dkim_signing_domain: "acmecorp.example",
        dns_spf_policy_present: true,
        dns_dmarc_policy: "reject",
        from_domain: "acmecorp.example",
        reply_to_domain: "gmail.com",
        return_path_domain: "acmecorp.example",
        received_hop_count: 2,
        from_reply_to_mismatch: true,
        provider_reported_sources: ["Authentication-Results header (provider-reported)"],
        independently_checked_dns: ["DNS TXT SPF (acmecorp.example)"],
        unavailable_checks: [],
        attachments: [{ filename: "offer.pdf", mime_type: "application/pdf", size_bytes: 1200 }],
        alignment_notes: [],
      },
      document_analysis: {
        filename: "offer.pdf",
        document_type: "pdf",
        file_size_bytes: 1200,
        page_count: 1,
        extracted_chars: 420,
        extraction_coverage: "full",
        extracted_urls_count: 1,
        warnings: [],
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      const s = String(url);
      if (s.endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      if (s.includes("/integrations/gmail/status")) {
        return new Response(
          JSON.stringify({
            configured: true,
            connected: true,
            account_email: "student@example.edu",
            scope: "https://www.googleapis.com/auth/gmail.readonly",
            permissions_summary: "Read-only",
            oauth_setup_required: false,
          }),
          { status: 200 },
        );
      }
      if (s.includes("/integrations/gmail/messages")) {
        return new Response(
          JSON.stringify({
            account_email: "student@example.edu",
            messages: [
              {
                message_id: "msg_99",
                thread_id: "t1",
                subject: "Internship Offer Letter",
                sender: "hr@acmecorp.example",
                date: "2026-12-12",
                snippet: "Please review...",
              },
            ],
          }),
          { status: 200 },
        );
      }
      if (s.includes("/integrations/gmail/analyze")) {
        expect(JSON.parse(String(init?.body)).ai_consent).toBe(true);
      }
      return new Response(JSON.stringify(emailReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.click(screen.getByTestId("open-other-inputs-btn"));

    await waitFor(() => {
      expect(screen.getByTestId("gmail-status-chip").textContent).toContain("student@example.edu");
    });

    fireEvent.click(screen.getByRole("button", { name: "Load Recent Emails" }));
    await waitFor(() => {
      expect(screen.getByText("Internship Offer Letter")).toBeTruthy();
    });

    const analyzeButtons = screen.getAllByRole("button", { name: /^Analyze Email$/ });
    expect(analyzeButtons[0]).toBeTruthy();
    const aiConsentCheckbox = screen.getByRole("checkbox", {
      name: "Allow AI analysis (sends scrubbed text to the AI provider)",
    }) as HTMLInputElement;
    fireEvent.click(aiConsentCheckbox);
    await waitFor(() => expect(aiConsentCheckbox.checked).toBe(true));
    fireEvent.click(analyzeButtons[0]!);
    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.getByTestId("email-auth-card")).toBeTruthy();
    expect(screen.getByTestId("document-analysis-card")).toBeTruthy();
    expect(screen.getByText("DKIM check")).toBeTruthy();
    expect(screen.getByText("Fail")).toBeTruthy();
  });

  it("uses progressive disclosure for evidence ('Why this result?') and technical rule references", async () => {
    const manyFindingsReport: RiskReportResponse = {
      ...MOCK_REPORT,
      status: "HIGH RISK / SUSPICIOUS",
      summary: "Multiple suspicious indicators detected.",
      findings: Array.from({ length: 5 }, (_, i) => ({
        finding_id: `f-${i + 1}`,
        signal_code: `SIG_${i + 1}`,
        title: `Finding Item ${i + 1}`,
        description: `Detailed evidence description ${i + 1}`,
        severity: i === 0 ? "critical" : i === 1 ? "medium" : "low",
        evidence_strength: i === 0 ? "Strong" : "Moderate",
        source_type: "deterministic_rule",
        source_reference: "opportunity_rules",
        observed_at: "2026-12-12T00:00:00Z",
        checked_at: "2026-12-12T00:00:00Z",
        method: "rule_match",
        coverage: "completed",
        correlation_group: `grp_${i + 1}`,
      })),
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(manyFindingsReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://example.org/offer" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });

    // Concise result screen limits findings to top 3, hides items 4-5 and raw rule metadata
    expect(screen.getByText("Finding Item 1")).toBeTruthy();
    expect(screen.getByText("Finding Item 3")).toBeTruthy();
    expect(screen.queryByText("Finding Item 4")).toBeNull();
    expect(screen.queryByTestId("evidence-view")).toBeNull();
    expect(screen.queryByText(/method:rule_match/i)).toBeNull();

    // Expanding a concise finding reveals verification method, source & confidence inline
    fireEvent.click(within(screen.getByTestId("top-finding-card-0")).getByRole("button"));
    expect(screen.getByText(/Automated pattern and signal analysis/i)).toBeTruthy();

    // Open dedicated Full Evidence View to see all 5 findings and technical details
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    expect(screen.getByTestId("evidence-view")).toBeTruthy();
    expect(screen.getByText("Finding Item 4")).toBeTruthy();

    fireEvent.click(screen.getByRole("button", { name: "Critical/High" }));
    expect(screen.getAllByText("Finding Item 1").length).toBeGreaterThanOrEqual(1);

    // Expand "Technical verification details" to inspect rule metadata
    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.getAllByText(/method:rule_match/i).length).toBe(5);
    expect(screen.getAllByText(/cov:completed/i).length).toBe(5);
  });

  it("renders clean human-readable Financial Summary without raw metadata noise", async () => {
    const referralReport: RiskReportResponse = {
      ...MOCK_REPORT,
      context_category: "referral_program",
      claims: {
        ...MOCK_REPORT.claims,
        claimed_organization: "InternVision",
        sender_email: "thirumala@internvision.in",
        stipend_or_salary: null,
        financial_claims: [
          {
            claim_type: "program_fee",
            amount: "₹3,500",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Total training or program fee",
            beneficiary: null,
            condition: null,
            refundability: "unknown",
            supporting_text: "Total program fee is ₹3,500.",
            source_reference: "extractor:financial_clause",
            evidence_strength: "Strong",
          },
          {
            claim_type: "referral_reward",
            amount: "₹800",
            currency: "INR",
            payment_direction: "conditional_reward",
            payment_purpose: "Referral reward per successful enrolment",
            beneficiary: null,
            condition: "per successful enrolment",
            refundability: "unknown",
            supporting_text: "Earn ₹800 referral reward per successful enrolment.",
            source_reference: "extractor:financial_clause",
            evidence_strength: "Strong",
          },
        ],
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(referralReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://internvision.in/referral" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });
    expect(screen.queryByTestId("financial-claims-card")).toBeNull();
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    expect(screen.getByTestId("financial-claims-card")).toBeTruthy();

    expect(screen.getByText("Program fee")).toBeTruthy();
    expect(screen.getByText("₹3,500")).toBeTruthy();
    expect(screen.getByText("Referral reward")).toBeTruthy();
    expect(screen.getByText("₹800")).toBeTruthy();
    expect(screen.queryByText(/refund:Unknown/i)).toBeNull();
    expect(screen.queryByText(/direction:outbound_from_user/i)).toBeNull();
    expect(screen.queryByText(/comp:/i)).toBeNull();

    fireEvent.click(screen.getAllByRole("button", { name: "Show source" })[0]!);
    expect(screen.getByText(/Total program fee is ₹3,500\./)).toBeTruthy();
  });

  it("renders Identity Provenance distinguishing outer sender from body-mentioned author and supporting text", async () => {
    const provenanceReport: RiskReportResponse = {
      ...MOCK_REPORT,
      context_category: "referral_program",
      claims: {
        ...MOCK_REPORT.claims,
        claimed_organization: "InternVision",
        sender_email: "johankingsley23@gmail.com",
        identity_records: [
          {
            role: "outer_sender",
            identifier: "johankingsley23@gmail.com",
            display_name: "Johan Kingsley",
            provenance: "gmail_dom_sender",
            confidence: "high",
            is_redacted: false,
          },
          {
            role: "body_mentioned_author",
            identifier: "thirumala@internvision.in",
            display_name: "Thirumala reddy",
            provenance: "message_body_attribution",
            confidence: "medium",
            is_redacted: false,
          },
        ],
        financial_claims: [
          {
            claim_type: "registration_fee",
            amount: "₹2,000",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Registration payment",
            beneficiary: null,
            condition: null,
            refundability: "unknown",
            supporting_text: "Pay ₹2,000 at registration.",
            source_reference: "extractor:financial_clause",
            evidence_strength: "Strong",
          },
        ],
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(provenanceReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://internvision.in/program" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("view-evidence-btn"));

    fireEvent.click(screen.getAllByRole("button", { name: "Show source" })[0]!);
    expect(screen.getByText(/Pay ₹2,000 at registration\./)).toBeTruthy();

    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    const identityCard = screen.getByTestId("identity-records-card");
    expect(identityCard).toBeTruthy();
    expect(within(identityCard).getByText("Gmail Outer Sender")).toBeTruthy();
    expect(within(identityCard).getByText("Body-Mentioned Author")).toBeTruthy();
    expect(within(identityCard).getByText(/Johan Kingsley <johankingsley23@gmail\.com>/)).toBeTruthy();
    expect(within(identityCard).getByText(/Thirumala reddy <thirumala@internvision\.in>/)).toBeTruthy();
  });

  it("renders Verification Breakdown dimensions, PARTIALLY_CORROBORATED warning, and User Assessment controls", async () => {
    const calibratedReport: RiskReportResponse = {
      ...MOCK_REPORT,
      status: "HIGH RISK / SUSPICIOUS",
      context_category: "referral_program",
      company_verification: {
        status: "PARTIALLY_CORROBORATED",
        claimed_company: "InternVision",
        official_website: "https://internvision.in/",
        careers_page_url: null,
        verified_claims: ["Corporate domain 'internvision.in' resolves in DNS."],
        unverified_claims: ["Payment beneficiary could not be independently verified."],
        contradictions: [],
        sources_checked: ["dns:internvision.in"],
        sources_unavailable: [],
        limitations: [
          "PARTIALLY_CORROBORATED reflects partial domain or website checks only and never proves sender authorization, message authenticity, or program legitimacy.",
        ],
        verification_breakdown: {
          domain_exists: "verified",
          organization_identity_corroborated: "unverified",
          sender_domain_authenticated: "unavailable",
          message_sender_authorized: "unverified",
          specific_program_verified: "unverified",
          payment_beneficiary_verified: "unverified",
        },
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      if (String(url).endsWith("/reports/feedback")) {
        return new Response(
          JSON.stringify({
            assertion_id: "33333333-3333-4333-8333-333333333333",
            scan_id: calibratedReport.scan_id,
            verdict: "suspicious",
            source_type: "user_assertion",
            is_independently_verified: false,
            note: "Suspicious referral pitch",
            reported_at: "2026-04-04T12:00:00Z",
            disclaimer:
              "Recorded as a user assertion only; not independently verified threat intelligence.",
          }),
          { status: 200 },
        );
      }
      return new Response(JSON.stringify(calibratedReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://internvision.in/referral" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });
    fireEvent.click(screen.getByTestId("view-evidence-btn"));

    // Expand technical details to verify clean human-readable dimensions & PARTIALLY_CORROBORATED warning
    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.getByTestId("verification-breakdown-chips")).toBeTruthy();
    expect(
      screen.getByText(/Partial domain or website presence never proves sender authorization/i),
    ).toBeTruthy();
    expect(screen.getByText("Sender authorization")).toBeTruthy();
    expect(screen.getByText("Payment beneficiary")).toBeTruthy();
    expect(screen.queryByText("domain:unavailable")).toBeNull();
    expect(screen.queryByText("spf_dkim:unavailable")).toBeNull();
    expect(screen.queryByText("sender_auth:unavailable")).toBeNull();

    // Discreet feedback opens on click
    fireEvent.click(screen.getByTestId("feedback-toggle-btn"));
    fireEvent.change(screen.getByLabelText("User assessment note"), {
      target: { value: "Suspicious referral pitch" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Suspicious" }));

    await waitFor(() => {
      expect(screen.getByTestId("user-feedback-saved")).toBeTruthy();
    });
    expect(screen.getByText(/Saved your feedback: suspicious/i)).toBeTruthy();
  });

  it("displays canonical Financial Summary separately from collapsed Illustrative Examples and expands 'Why this result?'", async () => {
    const separatedReport: RiskReportResponse = {
      ...MOCK_REPORT,
      status: "HIGH RISK / SUSPICIOUS",
      context_category: "referral_program",
      findings: [
        {
          finding_id: "f-sender",
          signal_code: "EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM",
          title: "Personal Email Sender Referencing Corporate Identity",
          description: "Outer sender uses personal webmail while referencing internvision.in.",
          severity: "medium",
          evidence_strength: "Moderate",
          source_type: "deterministic_rule",
          source_reference: "Rule:MSG_AUTH_01",
          observed_at: "2026-12-12T00:00:00Z",
          checked_at: "2026-12-12T00:00:00Z",
          method: "sender_provenance_check",
          coverage: "completed",
          correlation_group: "sender_authorization",
          recommended_action: "Verify with the organization directly.",
        },
      ],
      claims: {
        ...MOCK_REPORT.claims,
        identity_records: [
          {
            role: "outer_sender",
            identifier: "johankingsley23@gmail.com",
            display_name: "Johan Kingsley",
            provenance: "gmail_dom_sender",
            confidence: "high",
            is_redacted: false,
          },
          {
            role: "body_mentioned_author",
            identifier: "thirumala@internvision.in",
            display_name: "Thirumala reddy",
            provenance: "message_body_attribution",
            confidence: "medium",
            is_redacted: false,
          },
        ],
        financial_claims: [
          {
            claim_type: "referral_reward",
            amount: "₹800",
            currency: "INR",
            payment_direction: "conditional_reward",
            payment_purpose: "Referral reward",
            beneficiary: null,
            condition: "per successful referral",
            refundability: "unknown",
            supporting_text: "Intern Vision pays you ₹800",
            source_sentence: "Intern Vision pays you ₹800 per successful referral.",
            claim_scope: "primary_message",
            source_reference: "extractor:financial_span",
            evidence_strength: "Strong",
          },
          {
            claim_type: "program_fee",
            amount: "₹3,500",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Program fee",
            beneficiary: null,
            condition: null,
            refundability: "unknown",
            supporting_text: "Total program fee is ₹3,500",
            source_sentence: "Total program fee is ₹3,500.",
            claim_scope: "primary_message",
            source_reference: "extractor:financial_span",
            evidence_strength: "Strong",
          },
          {
            claim_type: "registration_fee",
            amount: "₹2,000",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Registration payment",
            beneficiary: null,
            condition: "at registration",
            refundability: "unknown",
            supporting_text: "Pay ₹2,000 at registration",
            source_sentence: "Pay ₹2,000 at registration.",
            claim_scope: "primary_message",
            source_reference: "extractor:financial_span",
            evidence_strength: "Strong",
          },
          {
            claim_type: "installment_schedule",
            amount: "₹1,500",
            currency: "INR",
            payment_direction: "schedule_or_deadline",
            payment_purpose: "Installment schedule",
            beneficiary: null,
            condition: "within 3-5 working days of the first payment",
            refundability: "unknown",
            supporting_text: "remaining ₹1,500 within 3-5 working days of the first payment",
            source_sentence: "Remaining ₹1,500 within 3-5 working days of the first payment.",
            claim_scope: "primary_message",
            source_reference: "extractor:financial_span",
            evidence_strength: "Moderate",
          },
        ],
        illustrative_financial_claims: [
          {
            claim_type: "registration_fee",
            amount: "₹2,000",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Upfront registration payment",
            beneficiary: null,
            condition: "at registration",
            refundability: "unknown",
            supporting_text: "Suppose 1 friend joins: they pay ₹2,000 at registration",
            source_sentence: "Suppose 1 friend joins: they pay ₹2,000 at registration.",
            claim_scope: "illustrative_example",
            source_reference: "extractor:financial_example",
            evidence_strength: "Strong",
          },
        ],
      },
      company_verification: {
        status: "PARTIALLY_CORROBORATED",
        claimed_company: "InternVision",
        official_website: "https://internvision.in/",
        careers_page_url: null,
        verified_claims: [],
        unverified_claims: [],
        contradictions: [],
        sources_checked: [],
        sources_unavailable: [],
        limitations: [],
        verification_breakdown: {
          domain_exists: "verified",
          organization_identity_corroborated: "unverified",
          sender_domain_authenticated: "unavailable",
          message_sender_authorized: "unverified",
          specific_program_verified: "unverified",
          payment_beneficiary_verified: "unverified",
        },
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(separatedReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://internvision.in/program" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
    });

    // Summary screen must NOT leak financial claims or findings before clicking View Evidence
    expect(screen.queryByTestId("financial-claims-card")).toBeNull();
    expect(screen.queryByTestId("evidence-findings-section")).toBeNull();
    fireEvent.click(screen.getByTestId("view-evidence-btn"));

    expect(screen.getByTestId("financial-claims-card")).toBeTruthy();
    expect(screen.getByTestId("illustrative-claims-section")).toBeTruthy();
    expect(screen.getByText("Financial Claims (4)")).toBeTruthy();
    expect(screen.getByText("Referral reward")).toBeTruthy();
    expect(screen.getByText("Program fee")).toBeTruthy();
    expect(screen.getByText("Registration payment")).toBeTruthy();
    expect(screen.getByText("Remaining payment")).toBeTruthy();

    // Illustrative examples stay collapsed until user clicks
    expect(screen.queryByText(/Registration payment \(Example\)/i)).toBeNull();
    fireEvent.click(screen.getByRole("button", { name: /Illustrative examples \(1/i }));
    expect(screen.getByText(/Registration payment \(Example\)/i)).toBeTruthy();

    // First finding in Evidence View is open and shows outer/body author guidance
    const panel = screen.getByTestId("evidence-findings-section");
    expect(panel).toBeTruthy();
    expect(screen.getByText(/Outer sender: johankingsley23@gmail\.com/i)).toBeTruthy();
    expect(screen.getByText(/Body-mentioned author: Thirumala reddy \(thirumala@internvision\.in\)/i)).toBeTruthy();
    expect(screen.getByText(/Sender authorization: Unverified/i)).toBeTruthy();
  });

  it("renders all five risk verdicts with distinct semantic status badges and explanations", async () => {
    const statuses = [
      "KNOWN MALICIOUS",
      "HIGH RISK / SUSPICIOUS",
      "NEEDS VERIFICATION",
      "NO KNOWN THREAT DETECTED",
      "UNABLE TO VERIFY",
    ] as const;

    for (const status of statuses) {
      const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
        if (String(url).endsWith("/health")) {
          return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
        }
        return new Response(
          JSON.stringify({
            ...MOCK_REPORT,
            scan_id: `status-${status}`,
            status,
          }),
          { status: 200 },
        );
      });
      const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
      render(<App apiClientOverride={client} />);
      fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
        target: { value: "https://example.org/check" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));
      await waitFor(() => {
        expect(screen.getByTestId("risk-status-badge").textContent).toBe(status);
      });
      expect(screen.getByTestId("summary-source")).toBeTruthy();
      expect(screen.getByTestId("main-explanation")).toBeTruthy();
      expect(screen.getByTestId("recommended-action")).toBeTruthy();
      expect(screen.getByTestId("view-evidence-btn")).toBeTruthy();
      cleanup();
    }
  });

  it("supports Light, Dark, and System theme switching and loading/empty states", async () => {
    const storageLocal: Record<string, unknown> = {};
    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        local: {
          get: vi.fn(async (k: string) => ({ [k]: storageLocal[k] })),
          set: vi.fn(async (obj: Record<string, unknown>) => Object.assign(storageLocal, obj)),
          remove: vi.fn(),
        },
        onChanged: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      runtime: { lastError: undefined },
    };

    const originalMatchMedia = window.matchMedia;
    window.matchMedia = vi.fn().mockImplementation((query: string) => ({
      matches: query.includes("dark"),
      media: query,
      onchange: null,
      addEventListener: vi.fn(),
      removeEventListener: vi.fn(),
      addListener: vi.fn(),
      removeListener: vi.fn(),
      dispatchEvent: vi.fn(),
    }));

    try {
      let resolveScan!: (res: Response) => void;
      const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
        if (String(url).endsWith("/health")) {
          return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
        }
        return new Promise<Response>((resolve) => {
          resolveScan = resolve;
        });
      });
      const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
      render(<App apiClientOverride={client} />);

      // System theme resolves dark when prefers-color-scheme: dark matches
      await waitFor(() => {
        expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
        expect(document.documentElement.getAttribute("data-theme-mode")).toBe("system");
      });

      // Cycle: system -> light -> dark -> system
      const themeBtn = screen.getByTestId("theme-toggle-btn");
      fireEvent.click(themeBtn);
      await waitFor(() => {
        expect(document.documentElement.getAttribute("data-theme")).toBe("light");
        expect(document.documentElement.getAttribute("data-theme-mode")).toBe("light");
      });

      fireEvent.click(themeBtn);
      await waitFor(() => {
        expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
        expect(document.documentElement.getAttribute("data-theme-mode")).toBe("dark");
      });

      // Recent strip hidden when history empty; shows once a scan completes
      expect(screen.queryByTestId("recent-history-strip")).toBeNull();

      // Loading skeleton & active 5-stage pipeline during scan
      fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
        target: { value: "https://phish.example.org/login" },
      });
      fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));
      await waitFor(() => {
        expect(screen.getByTestId("scan-progress")).toBeTruthy();
        expect(screen.getByTestId("security-pipeline-diagram")).toBeTruthy();
      });

      resolveScan(
        new Response(
          JSON.stringify({
            ...MOCK_REPORT,
            scan_id: "hist-mal-1",
            context_category: "phishing_email",
            status: "KNOWN MALICIOUS",
          }),
          { status: 200 },
        ),
      );
      await waitFor(() => {
        expect(screen.getByTestId("risk-status-badge").textContent).toBe("KNOWN MALICIOUS");
      });

      // Verify Analysis Overview shows honest Partial / Not checked state cleanly
      expect(screen.getByTestId("scan-completion-badge").textContent).toBe("Partially checked");
      expect(screen.getByTestId("risk-breakdown-grid").textContent).toContain("Not checked");

      // Return to Scanner -> verify Recent History Strip -> open Full History -> Filter & Clear
      fireEvent.click(screen.getByRole("button", { name: /Back to Scanner/i }));
      await waitFor(() => {
        expect(screen.getByTestId("recent-history-strip")).toBeTruthy();
      });
      fireEvent.click(screen.getByTestId("open-history-btn"));
      expect(screen.getByTestId("history-panel")).toBeTruthy();
      expect(screen.getByText(/Malicious/i)).toBeTruthy();

      fireEvent.click(screen.getByRole("tab", { name: "Clean" }));
      expect(screen.getByText("No matching scans")).toBeTruthy();

      fireEvent.click(screen.getByRole("button", { name: /Clear/i }));
      await waitFor(() => {
        expect(screen.getByText("No scan history yet")).toBeTruthy();
      });
    } finally {
      window.matchMedia = originalMatchMedia;
    }
  });

  it("never shows 'Checks complete' for partial scans, hides malformed 'rs 44' entities, and deduplicates financial claims preserving provenance", async () => {
    const partialAndDuplicateReport: RiskReportResponse = {
      ...MOCK_REPORT,
      scan_id: "88888888-8888-4888-8888-888888888888",
      status: "NEEDS VERIFICATION",
      input_type: "page",
      context_category: "website",
      claims: {
        ...MOCK_REPORT.claims,
        claimed_company: "comp:rs 44",
        stipend_or_salary: "rs 44",
        financial_claims: [
          {
            claim_type: "program_fee",
            amount: "₹3,500",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Program fee",
            beneficiary: null,
            condition: null,
            refundability: "unknown",
            supporting_text: "Program fee is ₹3,500.",
            source_sentence: "Total program fee is ₹3,500.",
            source_reference: "extractor:span_1",
            evidence_strength: "Strong",
          },
          {
            claim_type: "program_fee",
            amount: "₹3,500",
            currency: "INR",
            payment_direction: "outbound_from_user",
            payment_purpose: "Program fee",
            beneficiary: null,
            condition: null,
            refundability: "unknown",
            supporting_text: "Fee ₹3,500 total.",
            source_sentence: "Payable program fee equals ₹3,500.",
            source_reference: "extractor:span_2",
            evidence_strength: "Strong",
          },
        ],
      },
      checks_performed: ["context_classification", "dns_lookup"],
      checks_not_performed: [
        "url_pipeline:threat_intelligence (unconfigured)",
        "url_pipeline:rdap_domain_age (unavailable/skipped)",
      ],
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(partialAndDuplicateReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://example.org/post" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("analysis-overview-card")).toBeTruthy();
    });

    // Must say Partially checked — NEVER Checks complete
    expect(screen.getByTestId("scan-completion-badge").textContent).toBe("Partially checked");
    expect(screen.queryByText("Checks complete")).toBeNull();
    expect(screen.getByTestId("scan-completion-note").textContent).toMatch(/Not checked: Threat intelligence, Domain age/i);
    expect(screen.getByTestId("risk-breakdown-grid").textContent).toContain("Not checked");
    expect(screen.queryByText(/rs 44/i)).toBeNull();

    // Open Full Evidence -> verify financial claim deduplication & both provenance quotes kept
    fireEvent.click(screen.getByTestId("view-evidence-btn"));
    expect(screen.getByText("Financial Claims (1)")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Show source" }));
    expect(screen.getByText(/Total program fee is ₹3,500\./)).toBeTruthy();
    expect(screen.getByText(/Payable program fee equals ₹3,500\./)).toBeTruthy();
    expect(screen.getByText(/extractor:span_1, extractor:span_2/)).toBeTruthy();

    // Expand Technical details -> malformed entities remain sanitized out
    fireEvent.click(screen.getByTestId("technical-details-toggle"));
    expect(screen.queryByText(/comp:rs 44/i)).toBeNull();
    expect(screen.queryByText(/rs 44/i)).toBeNull();
  });

  it("uses noValidate text-url input so malformed URLs and unsupported schemes display inkSentry error-banner", async () => {
    const fetchMock = vi.fn(async () => new Response(JSON.stringify(MOCK_HEALTH), { status: 200 }));
    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    const form = screen.getByRole("form", { name: "Scan a link" });
    expect(form.hasAttribute("novalidate")).toBe(true);
    const input = screen.getByLabelText(/Suspicious URL/i) as HTMLInputElement;
    expect(input.type).toBe("text");

    fireEvent.change(input, { target: { value: "not-a-valid-url" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));
    await waitFor(() => {
      expect(screen.getByTestId("error-banner")).toBeTruthy();
    });

    fireEvent.change(input, { target: { value: "javascript:alert(1)" } });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));
    await waitFor(() => {
      expect(screen.getByTestId("error-banner").textContent).toMatch(/http:\/\/ or https:\/\//i);
    });
  });

  it("keeps verdict, Analysis overview, breakdown tiles, and recommended action consistent on Internshala and corroborated scans", async () => {
    const internshalaReport: RiskReportResponse = {
      ...MOCK_REPORT,
      scan_id: "99999999-9999-4999-8999-999999999999",
      input_type: "page",
      context_category: "internship_opportunity",
      status: "NEEDS VERIFICATION",
      summary: "Company and sender could not be independently verified.",
      claims: {
        ...MOCK_REPORT.claims,
        claimed_company: "StealthNova Labs",
        role_title: "Backend Intern",
      },
      company_verification: {
        status: "UNVERIFIED",
        claimed_company: "StealthNova Labs",
        official_website: null,
        careers_page_url: null,
        verified_claims: [],
        unverified_claims: ["No official corporate domain was found for 'StealthNova Labs'."],
        contradictions: [],
        sources_checked: [],
        sources_unavailable: [],
        limitations: [],
      },
      recruiter_verification: {
        status: "UNABLE_TO_VERIFY",
        recruiter_name: null,
        recruiter_email: null,
        recruiter_domain: null,
        reasons: ["No recruiter name or sender email was present."],
        sources_checked: [],
        sources_unavailable: ["recruiter_identity"],
        limitations: [],
      },
      urls: [
        {
          raw_url: "https://internshala.com/internship/detail/backend",
          normalized_url: "https://internshala.com/internship/detail/backend",
          registrable_domain: "internshala.com",
          is_idn_punycode: false,
          redirect_chain: ["https://internshala.com/internship/detail/backend"],
          final_url: "https://internshala.com/internship/detail/backend",
          final_domain: "internshala.com",
          threat_intel_hits: [],
          dns_resolved: true,
          domain_age_days: 1200,
          url_status: "UNABLE TO VERIFY",
          finding_codes: [],
        },
      ],
      checks_performed: ["context_classification", "company_verification", "recruiter_verification", "url_pipeline:dns_lookup"],
      checks_not_performed: [
        "url_pipeline:threat_intelligence (unconfigured)",
        "url_pipeline:safe_redirect_trace (failed/timed out)",
      ],
      recommended_action:
        "Key company or recruiter details could not be confirmed. Independently verify the recruiter via the organization's official website and never pay upfront fees.",
    };

    let callNum = 0;
    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      callNum += 1;
      if (callNum === 1) {
        return new Response(JSON.stringify(internshalaReport), { status: 200 });
      }
      const corroboratedPartialReport: RiskReportResponse = {
        ...MOCK_REPORT,
        scan_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        input_type: "email",
        context_category: "internship_opportunity",
        status: "NO KNOWN THREAT DETECTED",
        company_verification: {
          status: "CORROBORATED",
          claimed_company: "Acme Corp",
          official_website: "https://acmecorp.example/",
          careers_page_url: "https://acmecorp.example/careers",
          verified_claims: ["Verified corporate domain."],
          unverified_claims: [],
          contradictions: [],
          sources_checked: ["dns:acmecorp.example"],
          sources_unavailable: [],
          limitations: [],
        },
        recruiter_verification: {
          status: "CORROBORATED",
          recruiter_name: "Talent Team",
          recruiter_email: "talent@acmecorp.example",
          recruiter_domain: "acmecorp.example",
          reasons: ["Sender domain matches corroborated corporate domain."],
          sources_checked: ["sender_domain"],
          sources_unavailable: [],
          limitations: [],
        },
        checks_performed: ["context_classification", "company_verification", "recruiter_verification", "url_pipeline:dns_lookup"],
        checks_not_performed: ["url_pipeline:threat_intelligence (unconfigured)"],
        recommended_action:
          "No known threats were detected in the completed checks, but still confirm official company domains and never pay upfront internship or recruitment fees. Some verification checks were not completed, so confirm unfamiliar details independently.",
      };
      return new Response(JSON.stringify(corroboratedPartialReport), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://internshala.com/internship/detail/backend" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("risk-status-badge").textContent).toBe("NEEDS VERIFICATION");
    });
    // Must show Partially checked (not Unable to verify) while Verdict is NEEDS VERIFICATION
    expect(screen.getByTestId("scan-completion-badge").textContent).toBe("Partially checked");
    const gridText1 = screen.getByTestId("risk-breakdown-grid").textContent ?? "";
    expect(gridText1).toContain("Organization verificationUnverified");
    expect(gridText1).toContain("Sender verificationUnable to verify");
    expect(gridText1).toContain("Link reputationUnable to verify");
    expect(screen.getByTestId("recommended-action").textContent).toMatch(/company or recruiter details could not be confirmed/i);

    // Next scan: NO KNOWN THREAT DETECTED with corroborated company+recruiter & unconfigured TI
    fireEvent.click(screen.getByRole("button", { name: /Back to Scanner/i }));
    fireEvent.change(screen.getByLabelText(/Suspicious URL/i), {
      target: { value: "https://acmecorp.example/careers" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan Link" }));

    await waitFor(() => {
      expect(screen.getByTestId("risk-status-badge").textContent).toBe("NO KNOWN THREAT DETECTED");
    });
    expect(screen.getByTestId("scan-completion-badge").textContent).toBe("Partially checked");
    expect(screen.getByTestId("main-explanation").textContent).toMatch(/some checks did not run/i);
    expect(screen.getByTestId("main-explanation").textContent).toMatch(/does not guarantee safety/i);
    const gridText2 = screen.getByTestId("risk-breakdown-grid").textContent ?? "";
    expect(gridText2).toContain("Organization verificationVerified");
    expect(gridText2).toContain("Sender verificationVerified");
    expect(screen.getByTestId("recommended-action").textContent).not.toMatch(/^But still/i);
    expect(screen.getByTestId("recommended-action").textContent).toMatch(/Some verification checks were not completed/i);
  });
});
