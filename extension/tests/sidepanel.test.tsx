import { act, cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import manifest from "../manifest.json";
import { App } from "../src/popup/App";
import {
  handleContextMenuClick,
  MENU_SCAN_LINK_ID,
} from "../src/background/context-menu";
import { configureSidePanelBehavior } from "../src/background/service-worker";
import { InkSentryApiClient } from "../src/services/api-client";
import { ScanService } from "../src/services/scan-service";
import type { HealthResponse, RiskReportResponse } from "../src/types/api";

afterEach(() => {
  vi.useRealTimers();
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

function makeReport(overrides: Partial<RiskReportResponse> = {}): RiskReportResponse {
  return {
    scan_id: "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    input_type: "page",
    context_category: "referral_program",
    status: "HIGH RISK / SUSPICIOUS",
    summary: "Suspicious indicators detected.",
    claims: {
      claimed_company: "InternVision",
      claimed_company_domain: "internvision.in",
      role_title: null,
      stipend_or_salary: null,
      recruiter_name: null,
      sender_email: "johankingsley23@gmail.com",
      reply_to_email: null,
      contact_channels: [],
      requested_actions: [],
      source_platform: "gmail",
    },
    findings: [],
    urls: [],
    checks_performed: ["context_classification"],
    checks_not_performed: [],
    confidence_limitations: [],
    recommended_action: "Do not pay registration fees until independently verified.",
    checked_at: "2026-12-12T00:00:00Z",
    ...overrides,
  };
}

describe("Stage 4.2.5 Persistent Chrome Side Panel Migration", () => {
  it("configures manifest.json and sidePanel.setPanelBehavior({ openPanelOnActionClick: true }) without default_popup", () => {
    const m = manifest as {
      permissions: string[];
      host_permissions?: string[];
      side_panel?: { default_path?: string };
      action?: { default_popup?: string; default_title?: string };
    };

    expect(m.permissions).toContain("sidePanel");
    expect(m.permissions).toContain("tabs");
    expect(m.host_permissions ?? []).not.toContain("<all_urls>");
    expect(m.host_permissions ?? []).not.toContain("https://*/*");
    expect(m.side_panel?.default_path).toBe("sidepanel.html");
    expect(m.action?.default_popup).toBeUndefined();

    const setPanelBehavior = vi.fn(async () => undefined);
    (globalThis as { chrome?: unknown }).chrome = {
      sidePanel: { setPanelBehavior },
    };

    configureSidePanelBehavior();
    expect(setPanelBehavior).toHaveBeenCalledWith({ openPanelOnActionClick: true });
  });

  it("opens Chrome Side Panel and broadcasts pending action from context menu clicks", async () => {
    const store: Record<string, unknown> = {};
    const sidePanelOpen = vi.fn(async () => undefined);
    const setBadgeText = vi.fn(async () => undefined);
    const setBadgeBackgroundColor = vi.fn(async () => undefined);
    const sendMessage = vi.fn((_msg: unknown, cb?: () => void) => cb?.());

    (globalThis as { chrome?: unknown }).chrome = {
      storage: {
        session: {
          set: vi.fn(async (obj: Record<string, unknown>) => Object.assign(store, obj)),
          get: vi.fn(async (k: string) => ({ [k]: store[k] })),
          remove: vi.fn(async (k: string) => {
            delete store[k];
          }),
        },
      },
      action: { setBadgeText, setBadgeBackgroundColor },
      sidePanel: { open: sidePanelOpen },
      runtime: { sendMessage, lastError: undefined },
    };

    await handleContextMenuClick(
      {
        menuItemId: MENU_SCAN_LINK_ID,
        editable: false,
        pageUrl: "https://mail.google.com/mail/u/0/#inbox/abc",
        linkUrl: "https://forms.gle/suspicious",
      },
      { id: 10, windowId: 77, index: 0, pinned: false, highlighted: false, incognito: false, active: true, selected: false, discarded: false, autoDiscardable: true, groupId: -1 },
    );

    expect(setBadgeText).toHaveBeenCalledWith({ text: "1" });
    expect(sidePanelOpen).toHaveBeenCalledWith({ windowId: 77 });
    expect(sendMessage).toHaveBeenCalledWith(
      { type: "INKSENTRY_PENDING_ACTION" },
      expect.any(Function),
    );
  });

  it("persists across tab switches, isolates scan reports per tab, restores returning tab report, and clears on navigation", async () => {
    let onActivatedCb: ((info: chrome.tabs.TabActiveInfo) => void) | undefined;
    let onUpdatedCb:
      | ((tabId: number, changeInfo: chrome.tabs.TabChangeInfo, tab: chrome.tabs.Tab) => void)
      | undefined;
    let onRemovedCb: ((tabId: number) => void) | undefined;

    const tabsData: Record<number, { id: number; windowId: number; title: string; url: string }> = {
      101: {
        id: 101,
        windowId: 7,
        title: "INTERN VISION REFERRAL PROGRAM - Gmail",
        url: "https://mail.google.com/mail/u/0/#inbox/msg1",
      },
      102: {
        id: 102,
        windowId: 7,
        title: "Docs - Reference Architecture",
        url: "https://developer.chrome.com/docs/extensions/reference/api/sidePanel",
      },
    };

    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [tabsData[101]]),
        get: vi.fn(async (tabId: number) => tabsData[tabId]),
        onActivated: {
          addListener: vi.fn((cb) => {
            onActivatedCb = cb;
          }),
          removeListener: vi.fn(),
        },
        onUpdated: {
          addListener: vi.fn((cb) => {
            onUpdatedCb = cb;
          }),
          removeListener: vi.fn(),
        },
        onRemoved: {
          addListener: vi.fn((cb) => {
            onRemovedCb = cb;
          }),
          removeListener: vi.fn(),
        },
      },
      runtime: {
        onMessage: { addListener: vi.fn(), removeListener: vi.fn() },
        lastError: undefined,
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(makeReport()), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    const scanService = new ScanService(client, async (_tabId) => ({
      pageUrl: tabsData[101]!.url,
      pageTitle: tabsData[101]!.title,
      textContent: "Total program fee ₹3,500",
      textLength: 26,
      textTruncated: false,
      extractedLinks: [],
      detectedContext: "referral_program",
    }));

    render(<App apiClientOverride={client} scanServiceOverride={scanService} />);

    await waitFor(() => {
      expect(screen.getByText("INTERN VISION REFERRAL PROGRAM - Gmail")).toBeTruthy();
    });

    // Scan Tab 101 (Gmail)
    fireEvent.click(screen.getByRole("button", { name: "Scan This Page" }));
    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });

    // Switch to Tab 102 (Chrome Docs): panel stays open, context updates, Tab 101 report does NOT leak
    await act(async () => {
      onActivatedCb?.({ tabId: 102, windowId: 7 });
    });
    await waitFor(() => {
      expect(screen.getByText("Docs - Reference Architecture")).toBeTruthy();
    });
    expect(screen.queryByTestId("risk-report-panel")).toBeNull();

    // Switch back to Tab 101 (Gmail): exact saved report is restored automatically
    await act(async () => {
      onActivatedCb?.({ tabId: 101, windowId: 7 });
    });
    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
      expect(screen.getByText("INTERN VISION REFERRAL PROGRAM - Gmail")).toBeTruthy();
    });

    // Navigate Tab 101 to a different Gmail thread -> evicts stale scan report cleanly
    await act(async () => {
      const nextUrl = "https://mail.google.com/mail/u/0/#inbox/msg2";
      tabsData[101]!.url = nextUrl;
      tabsData[101]!.title = "Other Thread - Gmail";
      onUpdatedCb?.(
        101,
        { url: nextUrl, title: "Other Thread - Gmail" },
        tabsData[101] as unknown as chrome.tabs.Tab,
      );
    });
    await waitFor(() => {
      expect(screen.getByText("Other Thread - Gmail")).toBeTruthy();
    });
    expect(screen.queryByTestId("risk-report-panel")).toBeNull();

    // Removing active tab resets page summary cleanly
    await act(async () => {
      onRemovedCb?.(101);
    });
    expect(screen.getByText("No active tab")).toBeTruthy();
  });

  it("closes native Side Panel via explicit Close button without clearing settings/history, and falls back cleanly on Chrome < 141", async () => {
    const sidePanelClose = vi.fn(async () => undefined);
    const storageLocal: Record<string, unknown> = {
      inksentry_scan_history: [
        {
          scanId: "111",
          inputLabel: "https://example.org",
          status: "NO KNOWN THREAT DETECTED",
          checkedAt: "2026-12-12T00:00:00Z",
          source: "link",
        },
      ],
    };

    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [
          { id: 55, windowId: 99, title: "Active Page", url: "https://example.org" },
        ]),
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
        onRemoved: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      sidePanel: { close: sidePanelClose },
      storage: {
        local: {
          get: vi.fn(async (k: string) => ({ [k]: storageLocal[k] })),
          set: vi.fn(async (obj: Record<string, unknown>) => Object.assign(storageLocal, obj)),
          remove: vi.fn(),
        },
      },
      runtime: {
        onMessage: { addListener: vi.fn(), removeListener: vi.fn() },
        lastError: undefined,
      },
    };

    const fetchMock = vi.fn(async () => new Response(JSON.stringify(MOCK_HEALTH), { status: 200 }));
    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);

    render(<App apiClientOverride={client} />);

    await waitFor(() => {
      expect(screen.getByText("View all (1)")).toBeTruthy();
    });

    const closeBtn = screen.getByRole("button", { name: "Close inkSentry panel" });
    fireEvent.click(closeBtn);

    await waitFor(() => {
      expect(sidePanelClose).toHaveBeenCalledWith({ windowId: 99 });
    });
    // History, settings, and API status were NOT cleared
    expect(storageLocal.inksentry_scan_history).toHaveLength(1);
    expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");

    // Verify Chrome < 141 fallback when chrome.sidePanel.close is absent
    cleanup();
    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [
          { id: 55, windowId: 99, title: "Active Page", url: "https://example.org" },
        ]),
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
        onRemoved: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      sidePanel: {},
      runtime: {
        onMessage: { addListener: vi.fn(), removeListener: vi.fn() },
        lastError: undefined,
      },
    };

    render(<App apiClientOverride={client} />);
    fireEvent.click(screen.getByRole("button", { name: "Close inkSentry panel" }));

    await waitFor(() => {
      expect(screen.getByTestId("panel-close-notice").textContent).toMatch(/Chrome 141\+/i);
    });
  });

  it("displays Gmail title/domain cleanly, handles missing pre-scan tab metadata without false restricted state, and flags genuinely restricted chrome:// pages", async () => {
    let onActivatedCb: ((info: chrome.tabs.TabActiveInfo) => void) | undefined;

    const tabsData: Record<number, Partial<chrome.tabs.Tab>> = {
      // Tab 201: Simulates initial tab where Chrome has not exposed title/url yet
      201: { id: 201, windowId: 12 },
      // Tab 202: Genuinely restricted internal browser page
      202: {
        id: 202,
        windowId: 12,
        title: "Extensions",
        url: "chrome://extensions/",
      },
      // Tab 203: Normal Gmail message page with pendingUrl fallback
      203: {
        id: 203,
        windowId: 12,
        title: "INTERN VISION REFERRAL PROGRAM - user@gmail.com - Gmail",
        pendingUrl: "https://mail.google.com/mail/u/0/#inbox/FMfcgzGsmW",
      },
    };

    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [tabsData[201]]),
        get: vi.fn(async (tabId: number) => tabsData[tabId]),
        onActivated: {
          addListener: vi.fn((cb) => {
            onActivatedCb = cb;
          }),
          removeListener: vi.fn(),
        },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
        onRemoved: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      runtime: {
        onMessage: { addListener: vi.fn(), removeListener: vi.fn() },
        lastError: undefined,
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(makeReport()), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    const scanService = new ScanService(client, async (_tabId) => ({
      pageUrl: "https://mail.google.com/mail/u/0/#inbox/FMfcgzGsmW",
      pageTitle: "INTERN VISION REFERRAL PROGRAM - Gmail",
      textContent: "Total program fee ₹3,500",
      textLength: 26,
      textTruncated: false,
      extractedLinks: [],
      detectedContext: "email",
    }));

    render(<App apiClientOverride={client} scanServiceOverride={scanService} />);

    // Missing URL/title metadata must NEVER show "Untitled tab" or "Restricted or empty tab"
    await waitFor(() => {
      expect(screen.getByText("Active browser tab")).toBeTruthy();
      expect(screen.getByText("Active tab — click Scan This Page")).toBeTruthy();
    });
    expect(screen.queryByText("Untitled tab")).toBeNull();
    expect(screen.queryByText("Restricted or empty tab")).toBeNull();
    expect(screen.queryByText(/Browser system page/i)).toBeNull();

    // Scanning resolves real Gmail title/domain and saves report under resolved URL
    fireEvent.click(screen.getByRole("button", { name: "Scan This Page" }));
    await waitFor(() => {
      expect(screen.getByText("INTERN VISION REFERRAL PROGRAM - Gmail")).toBeTruthy();
      expect(screen.getByText("mail.google.com")).toBeTruthy();
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });

    // Switch to genuinely restricted chrome://extensions tab
    await act(async () => {
      onActivatedCb?.({ tabId: 202, windowId: 12 });
    });
    await waitFor(() => {
      expect(screen.getByText("Restricted (chrome://extensions)")).toBeTruthy();
      expect(screen.getByText(/Browser system page/i)).toBeTruthy();
    });
    expect(screen.queryByTestId("risk-report-panel")).toBeNull();

    // Switch to Gmail tab using pendingUrl and verify title + mail.google.com display cleanly
    await act(async () => {
      onActivatedCb?.({ tabId: 203, windowId: 12 });
    });
    await waitFor(() => {
      expect(screen.getByText("INTERN VISION REFERRAL PROGRAM - user@gmail.com - Gmail")).toBeTruthy();
      expect(screen.getByText("mail.google.com")).toBeTruthy();
    });
    expect(screen.queryByText(/Browser system page/i)).toBeNull();
  });
});

describe("Stage 5.1 Phase 5 Extension Reliability & Recovery", () => {
  it("starts offline, runs bounded auto-reconnect without infinite loop, and recovers manually via pill/retry", async () => {
    vi.useFakeTimers();
    let backendOnline = false;
    let healthCalls = 0;

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (String(url).endsWith("/health")) {
        healthCalls += 1;
        if (!backendOnline) {
          throw new TypeError("Connection refused");
        }
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(JSON.stringify(makeReport()), { status: 200 });
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    render(<App apiClientOverride={client} />);

    // Initial check (2 fetch attempts due to single transient GET retry) -> Offline
    await act(async () => {
      await vi.advanceTimersByTimeAsync(200);
    });
    expect(screen.getByTestId("backend-status-pill").textContent).toContain("Offline");
    const callsAfterBoot = healthCalls;

    // Advance through all 3 bounded reconnect windows (3s + 6s + 12s) while still offline
    await act(async () => {
      await vi.advanceTimersByTimeAsync(25_000);
    });
    expect(screen.getByTestId("backend-status-pill").textContent).toContain("Offline");
    const callsAfterBoundedRetries = healthCalls;
    expect(callsAfterBoundedRetries).toBeGreaterThan(callsAfterBoot);

    // Advance another 60s — MUST NOT loop infinitely once retry budget is exhausted
    await act(async () => {
      await vi.advanceTimersByTimeAsync(60_000);
    });
    expect(healthCalls).toBe(callsAfterBoundedRetries);

    // Backend starts up; clicking the status pill manually recovers to Online
    backendOnline = true;
    await act(async () => {
      fireEvent.click(screen.getByTestId("backend-status-pill"));
      await vi.advanceTimersByTimeAsync(200);
    });
    expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
  });

  it("handles mid-session disconnect cleanly without losing prior tab report, and recovers when backend restarts", async () => {
    let backendOnline = true;
    const tabsData: Record<number, Partial<chrome.tabs.Tab>> = {
      10: { id: 10, windowId: 1, title: "Target Page", url: "https://example.org/job" },
    };

    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [tabsData[10]]),
        get: vi.fn(async (id: number) => tabsData[id]),
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
        onRemoved: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      runtime: {
        onMessage: { addListener: vi.fn(), removeListener: vi.fn() },
        lastError: undefined,
      },
    };

    const fetchMock = vi.fn(async (url: RequestInfo | URL) => {
      if (!backendOnline) {
        throw new TypeError("Failed to fetch");
      }
      if (String(url).endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      return new Response(
        JSON.stringify(makeReport({ scan_id: "scan-alive-1", context_category: "job_opportunity" })),
        { status: 200 },
      );
    });

    const client = new InkSentryApiClient({}, fetchMock as unknown as typeof fetch);
    const scanService = new ScanService(client, async () => ({
      pageUrl: "https://example.org/job",
      pageTitle: "Target Page",
      textContent: "Software Engineering role details",
      textLength: 33,
      textTruncated: false,
      extractedLinks: [],
      detectedContext: "website",
    }));

    render(<App apiClientOverride={client} scanServiceOverride={scanService} />);

    await waitFor(() => {
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
    });

    // First scan succeeds
    fireEvent.click(screen.getByRole("button", { name: "Scan This Page" }));
    await waitFor(() => {
      expect(screen.getByTestId("risk-report-panel")).toBeTruthy();
    });

    // Backend disconnects during a second scan
    backendOnline = false;
    fireEvent.click(screen.getByRole("button", { name: "Back to Scanner" }));
    await waitFor(() => {
      expect(screen.getByRole("button", { name: "Scan This Page" })).toBeTruthy();
    });
    fireEvent.click(screen.getByRole("button", { name: "Scan This Page" }));

    await waitFor(() => {
      expect(screen.getByTestId("error-banner").textContent).toMatch(/Unable to reach the inkSentry backend/i);
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Offline");
      expect(screen.getByRole("button", { name: "Retry Connection" })).toBeTruthy();
    });

    // Backend restarts; clicking Retry Connection restores Online state
    backendOnline = true;
    fireEvent.click(screen.getByRole("button", { name: "Retry Connection" }));

    await waitFor(() => {
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
      expect(screen.queryByTestId("error-banner")).toBeNull();
    });
  });

  it("handles revoked token (401) without false Offline pill, hot-reloads updated token from storage.onChanged, and prevents stale concurrent scan overwrite", async () => {
    const storageLocal: Record<string, unknown> = {
      inksentry_settings: {
        backendBaseUrl: "http://127.0.0.1:8000",
        apiToken: "revoked_token_old",
        requestTimeoutMs: 15000,
        themeMode: "system",
      },
      inksentry_pending_action: {
        actionType: "link",
        payload: "https://stale-slow.example.com/offer",
        createdAt: Date.now(),
      },
    };
    let onStorageChangedCb:
      | ((changes: Record<string, chrome.storage.StorageChange>, area: string) => void)
      | undefined;
    let onRuntimeMessageCb:
      | ((message: unknown, sender: chrome.runtime.MessageSender) => void)
      | undefined;

    (globalThis as { chrome?: unknown }).chrome = {
      tabs: {
        query: vi.fn(async () => [{ id: 77, windowId: 2, title: "Test Tab", url: "https://example.org" }]),
        onActivated: { addListener: vi.fn(), removeListener: vi.fn() },
        onUpdated: { addListener: vi.fn(), removeListener: vi.fn() },
        onRemoved: { addListener: vi.fn(), removeListener: vi.fn() },
      },
      storage: {
        local: {
          get: vi.fn(async (key: string) => ({ [key]: storageLocal[key] })),
          set: vi.fn(async (obj: Record<string, unknown>) => Object.assign(storageLocal, obj)),
          remove: vi.fn(async (key: string) => {
            delete storageLocal[key];
          }),
        },
        onChanged: {
          addListener: vi.fn((cb) => {
            onStorageChangedCb = cb;
          }),
          removeListener: vi.fn(),
        },
      },
      runtime: {
        id: "ext-test-id",
        onMessage: {
          addListener: vi.fn((cb) => {
            onRuntimeMessageCb = cb;
          }),
          removeListener: vi.fn(),
        },
        sendMessage: vi.fn(),
        openOptionsPage: vi.fn(),
        lastError: undefined,
      },
    };

    let resolveStaleScan!: (res: Response) => void;
    const seenAuthHeaders: string[] = [];

    const originalFetch = globalThis.fetch;
    globalThis.fetch = vi.fn(async (url: RequestInfo | URL, init?: RequestInit) => {
      const urlStr = String(url);
      if (urlStr.endsWith("/health")) {
        return new Response(JSON.stringify(MOCK_HEALTH), { status: 200 });
      }
      const headers = (init?.headers ?? {}) as Record<string, string>;
      const auth = headers.Authorization ?? "";
      seenAuthHeaders.push(auth);
      const bodyStr = String(init?.body ?? "");

      // Delay the queued context-menu scan so a newer concurrent scan can supersede it
      if (bodyStr.includes("stale-slow.example.com")) {
        return await new Promise<Response>((resolve) => {
          resolveStaleScan = resolve;
        });
      }
      if (auth !== "Bearer fresh_token_new") {
        return new Response(
          JSON.stringify({ error: { code: "UNAUTHORIZED", message: "Invalid token" } }),
          { status: 401 },
        );
      }
      return new Response(
        JSON.stringify(
          makeReport({
            scan_id: "fresh-scan-winner",
            status: "NO KNOWN THREAT DETECTED",
            summary: "Fresh scan succeeded with updated token.",
          }),
        ),
        { status: 200 },
      );
    }) as unknown as typeof fetch;

    try {
      render(<App />);

      // Wait until pending context link scan is in flight with old token
      await waitFor(() => {
        expect(seenAuthHeaders.length).toBeGreaterThanOrEqual(1);
      });

      // Hot-reload new token via chrome.storage.onChanged (simulates Options save in another tab)
      storageLocal.inksentry_settings = {
        backendBaseUrl: "http://127.0.0.1:8000",
        apiToken: "fresh_token_new",
        requestTimeoutMs: 15000,
        themeMode: "system",
      };
      await act(async () => {
        onStorageChangedCb?.(
          {
            inksentry_settings: {
              newValue: storageLocal.inksentry_settings,
            },
          },
          "local",
        );
      });

      // Trigger a newer concurrent context-menu scan using the newly persisted token
      storageLocal.inksentry_pending_action = {
        actionType: "link",
        payload: "https://fresh-fast.example.org/check",
        createdAt: Date.now(),
      };
      await act(async () => {
        onRuntimeMessageCb?.(
          { type: "INKSENTRY_PENDING_ACTION" },
          { id: "ext-test-id" } as chrome.runtime.MessageSender,
        );
      });

      await waitFor(() => {
        const text = screen.getByTestId("risk-report-panel").textContent ?? "";
        expect(text).toContain("fresh-fast.example.org");
        expect(text).toContain("NO KNOWN THREAT DETECTED");
      });

      // Now resolve the older stale scan with 401 — MUST NOT overwrite newer report or show error banner!
      await act(async () => {
        resolveStaleScan(
          new Response(JSON.stringify({ error: { code: "UNAUTHORIZED", message: "Old token" } }), {
            status: 401,
          }),
        );
      });

      const reportAfterStale = screen.getByTestId("risk-report-panel").textContent ?? "";
      expect(reportAfterStale).toContain("fresh-fast.example.org");
      expect(reportAfterStale).toContain("NO KNOWN THREAT DETECTED");
      expect(screen.queryByTestId("error-banner")).toBeNull();
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
      expect(seenAuthHeaders).toContain("Bearer revoked_token_old");
      expect(seenAuthHeaders).toContain("Bearer fresh_token_new");

      // Also verify an un-superseded 401 keeps backend status Online and shows Settings button
      storageLocal.inksentry_pending_action = {
        actionType: "link",
        payload: "https://revoked-check.example.org/test",
        createdAt: Date.now(),
      };
      storageLocal.inksentry_settings = {
        backendBaseUrl: "http://127.0.0.1:8000",
        apiToken: "expired_token_check",
        requestTimeoutMs: 15000,
        themeMode: "system",
      };
      await act(async () => {
        onStorageChangedCb?.(
          { inksentry_settings: { newValue: storageLocal.inksentry_settings } },
          "local",
        );
      });
      await act(async () => {
        onRuntimeMessageCb?.(
          { type: "INKSENTRY_PENDING_ACTION" },
          { id: "ext-test-id" } as chrome.runtime.MessageSender,
        );
      });
      await waitFor(() => {
        expect(screen.getByRole("button", { name: "Open Settings to Configure Token" })).toBeTruthy();
      });
      expect(screen.getByTestId("backend-status-pill").textContent).toContain("Online");
    } finally {
      globalThis.fetch = originalFetch;
    }
  });
});
