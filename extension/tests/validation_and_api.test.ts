import { describe, expect, it, vi } from "vitest";
import { ApiClientError, InkSentryApiClient, isValidRiskReportResponse } from "../src/services/api-client";
import { ScanService } from "../src/services/scan-service";
import { loadScanHistory, loadSettings } from "../src/services/storage-service";
import type { RiskReportResponse } from "../src/types/api";
import { classifyActiveTab, classifyManualInput, isRestrictedBrowserUrl, normalizeBackendUrl, validateClientUrl } from "../src/utils/validation";

function sampleReport(overrides: Partial<RiskReportResponse> = {}): RiskReportResponse {
  return {
    scan_id: "11111111-1111-4111-8111-111111111111",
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
    urls: [],
    checks_performed: ["url_normalization", "dns_lookup"],
    checks_not_performed: ["threat_intelligence (unconfigured)"],
    confidence_limitations: ["This is not a guarantee of safety."],
    recommended_action: "Verify official company domain independently.",
    checked_at: "2026-12-12T00:00:00Z",
    ...overrides,
  };
}

describe("URL validation and manual classification", () => {
  it("validates http/https and refangs safe defanged URLs while rejecting dangerous inputs", () => {
    expect(validateClientUrl("hxxps://portal[.]example[.]com/apply").normalizedCandidate).toBe(
      "https://portal.example.com/apply",
    );
    expect(validateClientUrl("javascript:alert(1)").valid).toBe(false);
    expect(validateClientUrl("file:///etc/passwd").valid).toBe(false);
    expect(validateClientUrl("https://user:pass@example.com").valid).toBe(false);
    expect(validateClientUrl("   ").valid).toBe(false);
    expect(validateClientUrl(`https://${"a".repeat(2050)}.com`).valid).toBe(false);
  });

  it("extracts embedded URLs from non-URL manual messages", () => {
    const res = classifyManualInput(
      "Congrats! Pay fee at https://bit.ly/3fakeOffer and confirm at https://example.org/help.",
    );
    expect(res.mode).toBe("non_url_text");
    expect(res.embeddedUrls).toEqual(["https://bit.ly/3fakeOffer", "https://example.org/help"]);
  });
});

describe("InkSentryApiClient & ScanService", () => {
  it("constructs authenticated analyze/url requests and parses RiskReportResponse", async () => {
    const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      expect(String(input)).toBe("http://127.0.0.1:8000/api/v1/analyze/url");
      const headers = init?.headers as Record<string, string>;
      expect(headers.Authorization).toBe("Bearer client-tok-123");
      const body = JSON.parse(String(init?.body));
      expect(body).toEqual({
        url: "https://careers.example.com/apply",
        source_context: "whatsapp",
        consent_granted: true,
      });
      return new Response(JSON.stringify(sampleReport()), { status: 200 });
    });

    const client = new InkSentryApiClient(
      { backendBaseUrl: "http://127.0.0.1:8000", apiToken: "client-tok-123" },
      fetchMock as unknown as typeof fetch,
    );
    const service = new ScanService(client);
    const out = await service.scanUrl("https://careers.example.com/apply", "whatsapp");
    expect(out.report.status).toBe("NO KNOWN THREAT DETECTED");
  });

  it("maps 401 auth errors, network failures, timeouts, and invalid backend JSON cleanly", async () => {
    const authClient = new InkSentryApiClient(
      {},
      vi.fn(async () =>
        new Response(
          JSON.stringify({ error: { code: "UNAUTHORIZED", message: "Missing token", correlation_id: "r1", details: [] } }),
          { status: 401 },
        ),
      ) as unknown as typeof fetch,
    );
    await expect(authClient.checkHealth()).rejects.toMatchObject({ kind: "auth_error", statusCode: 401 });

    const netClient = new InkSentryApiClient(
      {},
      vi.fn(async () => {
        throw new TypeError("Failed to fetch");
      }) as unknown as typeof fetch,
    );
    await expect(netClient.checkHealth()).rejects.toMatchObject({ kind: "network_error" });

    const timeoutClient = new InkSentryApiClient(
      { requestTimeoutMs: 50 },
      vi.fn(async () => {
        throw new DOMException("Aborted", "AbortError");
      }) as unknown as typeof fetch,
    );
    await expect(timeoutClient.checkHealth()).rejects.toMatchObject({ kind: "timeout" });

    const invalidClient = new InkSentryApiClient(
      {},
      vi.fn(async () => new Response(JSON.stringify({ unexpected: true }), { status: 200 })) as unknown as typeof fetch,
    );
    await expect(invalidClient.analyzeUrl({ url: "https://example.com", consent_granted: true })).rejects.toMatchObject({
      kind: "invalid_response",
    });
  });

  it("handles restricted URLs, permission errors, and Stage 3 manual text analysis", async () => {
    const fetchMock = vi.fn(async (_url: RequestInfo | URL, init?: RequestInit) => {
      const envelope = JSON.parse(String(init?.body));
      expect(envelope.input_type).toBe("text");
      expect(envelope.ai_consent).toBe(true);
      return new Response(
        JSON.stringify(
          sampleReport({
            input_type: "text",
            context_category: "recruitment_message",
            status: "HIGH RISK / SUSPICIOUS",
            summary: "Upfront fee requested.",
          }),
        ),
        { status: 200 },
      );
    });
    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);

    const service = new ScanService(client, async () => {
      throw new Error("Cannot access contents of url");
    }, true);

    await expect(service.scanCurrentPage(1, "chrome://settings")).rejects.toBeInstanceOf(ApiClientError);
    await expect(service.scanCurrentPage(1, "https://example.com")).rejects.toThrow(
      /Unable to extract page content/i,
    );

    const manualResult = await service.submitManualScan(
      "Urgent internship offer! Pay Rs 1500 registration fee at https://bit.ly/offer123",
    );
    expect(manualResult.kind).toBe("link_scan");
    if (manualResult.kind === "link_scan") {
      expect(manualResult.report.status).toBe("HIGH RISK / SUSPICIOUS");
    }
  });

  it("distinguishes Gmail and unavailable tab metadata from genuinely restricted Chrome pages", async () => {
    expect(isRestrictedBrowserUrl("https://mail.google.com/mail/u/0/#inbox/abc")).toBe(false);
    expect(isRestrictedBrowserUrl("")).toBe(false);
    expect(isRestrictedBrowserUrl(undefined)).toBe(false);
    expect(isRestrictedBrowserUrl("chrome://extensions")).toBe(true);
    expect(isRestrictedBrowserUrl("edge://settings")).toBe(true);
    expect(isRestrictedBrowserUrl("about:blank")).toBe(true);
    expect(isRestrictedBrowserUrl("file:///tmp/test.html")).toBe(true);
    expect(isRestrictedBrowserUrl("https://chromewebstore.google.com/detail/xyz")).toBe(true);

    expect(classifyActiveTab(101, "https://mail.google.com/mail/u/0/#inbox/abc")).toEqual({
      kind: "inspectable",
      pageRestricted: false,
      hostDisplay: "mail.google.com",
    });
    expect(classifyActiveTab(101, "")).toEqual({
      kind: "metadata_unavailable",
      pageRestricted: false,
      hostDisplay: "Active tab — click Scan This Page",
    });
    expect(classifyActiveTab(102, "chrome://extensions")).toEqual({
      kind: "restricted",
      pageRestricted: true,
      hostDisplay: "Restricted (chrome://extensions)",
    });
    expect(classifyActiveTab(null, "")).toEqual({
      kind: "no_tab",
      pageRestricted: false,
      hostDisplay: "Select a browser tab",
    });
  });

  it("requests only single-origin optional host permission on Scan This Page if activeTab was not granted", async () => {
    const fetchMock = vi.fn(async () =>
      new Response(
        JSON.stringify(
          sampleReport({
            input_type: "page",
            context_category: "referral_program",
            status: "NEEDS VERIFICATION",
          }),
        ),
        { status: 200 },
      ),
    );
    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);

    const requestPermission = vi.fn(async () => true);
    (globalThis as { chrome?: unknown }).chrome = {
      permissions: { request: requestPermission },
    };

    let attempts = 0;
    const service = new ScanService(client, async () => {
      attempts += 1;
      if (attempts === 1) {
        throw new Error("Cannot access contents of url \"https://mail.google.com/mail/u/0/#inbox/abc\". Extension manifest must request permission to access the respective host.");
      }
      return {
        pageUrl: "https://mail.google.com/mail/u/0/#inbox/abc",
        pageTitle: "INTERN VISION REFERRAL PROGRAM - Gmail",
        textContent: "Earn Rs 800 referral reward.",
        textLength: 28,
        textTruncated: false,
        extractedLinks: [],
        detectedContext: "email",
      };
    });

    try {
      const outcome = await service.scanCurrentPage(11, "https://mail.google.com/mail/u/0/#inbox/abc");
      expect(outcome.kind).toBe("page_scan");
      expect(attempts).toBe(2);
      expect(requestPermission).toHaveBeenCalledWith({
        origins: ["https://mail.google.com/*"],
      });
    } finally {
      delete (globalThis as { chrome?: unknown }).chrome;
    }
  });

  it("hardens storage against corrupt data, rejects cleartext remote HTTP backends, and validates partial API payloads", async () => {
    expect(normalizeBackendUrl("http://127.0.0.1:8000/")).toBe("http://127.0.0.1:8000");
    expect(normalizeBackendUrl("https://api.inksentry.example/")).toBe("https://api.inksentry.example");
    expect(() => normalizeBackendUrl("http://remote.inksentry.example:8000")).toThrow(/https:\/\//i);

    expect(isValidRiskReportResponse({ scan_id: "1", status: "UNKNOWN_BOGUS" })).toBe(false);
    expect(
      isValidRiskReportResponse({
        ...sampleReport(),
        claims: undefined,
      }),
    ).toBe(false);

    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        local: {
          get: vi.fn(async (key: string) => {
            if (key === "inksentry_settings") {
              return {
                inksentry_settings: {
                  backendBaseUrl: "http://remote-insecure.example",
                  apiToken: 12345,
                  requestTimeoutMs: "not-a-number",
                  themeMode: "neon",
                },
              };
            }
            return {
              inksentry_scan_history: [
                null,
                { scanId: "", status: "BOGUS" },
                {
                  scanId: "valid-1",
                  inputLabel: "example.org",
                  status: "NO KNOWN THREAT DETECTED",
                  checkedAt: "2026-12-12T00:00:00Z",
                  source: "link",
                },
              ],
            };
          }),
        },
      },
    };
    try {
      const safeSettings = await loadSettings();
      expect(safeSettings.backendBaseUrl).toBe("http://127.0.0.1:8000");
      expect(safeSettings.apiToken).toBe("");
      expect(safeSettings.requestTimeoutMs).toBe(15000);
      expect(safeSettings.themeMode).toBe("system");
      expect(safeSettings.aiConsent).toBe(false);

      const safeHistory = await loadScanHistory();
      expect(safeHistory).toHaveLength(1);
      expect(safeHistory[0]?.scanId).toBe("valid-1");
    } finally {
      delete (globalThis as { chrome?: unknown }).chrome;
    }

    const malformedGmailClient = new InkSentryApiClient(
      {},
      vi.fn(async () => new Response(JSON.stringify({ unexpected: true }), { status: 200 })) as unknown as typeof fetch,
    );
    await expect(malformedGmailClient.getGmailStatus()).rejects.toMatchObject({ kind: "invalid_response" });
    await expect(malformedGmailClient.listGmailMessages()).rejects.toMatchObject({ kind: "invalid_response" });
  });

  it("retries transient GET network/503 errors at most once, never retries POST/401/403/429/500/timeout, and never logs secrets", async () => {
    const consoleSpy = vi.spyOn(console, "info").mockImplementation(() => undefined);
    const consoleErrSpy = vi.spyOn(console, "error").mockImplementation(() => undefined);
    const secretToken = "inksentry_beta_secret_XYZ_999";

    try {
      // 1. Transient 503 on GET /health recovers on bounded retry (total 2 calls)
      let healthCalls = 0;
      const recoveringClient = new InkSentryApiClient(
        { apiToken: secretToken },
        vi.fn(async () => {
          healthCalls += 1;
          if (healthCalls === 1) {
            return new Response(JSON.stringify({ error: { message: "Starting up" } }), { status: 503 });
          }
          return new Response(
            JSON.stringify({
              status: "ok",
              service: "inksentry-api",
              version: "1.0.0",
              timestamp: "2026-12-12T00:00:00Z",
              components: { database: "ready" },
            }),
            { status: 200 },
          );
        }) as unknown as typeof fetch,
      );
      const recovered = await recoveringClient.checkHealth();
      expect(recovered.status).toBe("ok");
      expect(healthCalls).toBe(2);

      // 2. Persistent network failure on GET stops cleanly after 1 bounded retry (total 2 calls)
      let getFailCalls = 0;
      const alwaysDownClient = new InkSentryApiClient(
        { apiToken: secretToken },
        vi.fn(async () => {
          getFailCalls += 1;
          throw new TypeError("Failed to fetch");
        }) as unknown as typeof fetch,
      );
      await expect(alwaysDownClient.checkHealth()).rejects.toMatchObject({ kind: "network_error" });
      expect(getFailCalls).toBe(2);

      // 3. POST mutations must NEVER auto-retry on network failure, 403, 429, or 500
      for (const scenario of [
        { name: "network", status: 0, kind: "network_error" },
        { name: "403", status: 403, kind: "auth_error" },
        { name: "429", status: 429, kind: "rate_limited" },
        { name: "500", status: 500, kind: "server_error" },
      ] as const) {
        let postCalls = 0;
        const postClient = new InkSentryApiClient(
          { apiToken: secretToken },
          vi.fn(async () => {
            postCalls += 1;
            if (scenario.status === 0) {
              throw new TypeError("Disconnected mid-scan");
            }
            return new Response(
              JSON.stringify({ error: { code: "ERR", message: `HTTP ${scenario.status}` } }),
              { status: scenario.status },
            );
          }) as unknown as typeof fetch,
        );
        await expect(
          postClient.analyzeUrl({ url: "https://example.org", consent_granted: true }),
        ).rejects.toMatchObject({ kind: scenario.kind });
        expect(postCalls).toBe(1);
      }

      // 4. Verify secret tester token never leaked to console logs
      const allLogged = [
        ...consoleSpy.mock.calls.flat().map((item) => JSON.stringify(item)),
        ...consoleErrSpy.mock.calls.flat().map((item) => JSON.stringify(item)),
      ].join(" ");
      expect(allLogged).not.toContain(secretToken);
    } finally {
      consoleSpy.mockRestore();
      consoleErrSpy.mockRestore();
    }
  });
});
