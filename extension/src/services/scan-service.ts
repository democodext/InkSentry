import type { ContentEnvelope } from "../types/api";
import type {
  ExtractedPagePayload,
  PageScanOutcome,
  ScanOutcome,
  UnsupportedManualOutcome,
} from "../types/scan";
import { sanitizeSingleLine, sanitizeVisibleText } from "../utils/sanitization";
import {
  classifyManualInput,
  isRestrictedBrowserUrl,
  MAX_MANUAL_TEXT_LENGTH,
  validateClientUrl,
} from "../utils/validation";
import { ApiClientError, InkSentryApiClient } from "./api-client";
import { appendScanHistory } from "./storage-service";

export type PageExtractorFn = (tabId: number) => Promise<ExtractedPagePayload>;

export async function extractTabViaChromeScripting(tabId: number): Promise<ExtractedPagePayload> {
  if (typeof chrome === "undefined" || !chrome.scripting?.executeScript) {
    throw new Error("Chrome scripting permission is unavailable in this context.");
  }

  await chrome.scripting.executeScript({
    target: { tabId },
    files: ["content/page-extractor.js"],
  });

  const results = await chrome.scripting.executeScript({
    target: { tabId },
    func: () => {
      const fn = (globalThis as { __inkSentryExtractPage?: () => ExtractedPagePayload })
        .__inkSentryExtractPage;
      return fn ? fn() : null;
    },
  });

  const payload = results[0]?.result as ExtractedPagePayload | null | undefined;
  if (!payload || typeof payload.pageUrl !== "string") {
    throw new Error("Page extraction returned no readable content.");
  }
  return payload;
}

function domainLabelFromUrl(rawUrl: string): string {
  try {
    return new URL(rawUrl).hostname || rawUrl.slice(0, 60);
  } catch {
    return rawUrl.slice(0, 60);
  }
}

export type ScanStageCallback = (stage: "source" | "content" | "verification") => void;

export class ScanService {
  private readonly apiClient: InkSentryApiClient;
  private readonly extractTab: PageExtractorFn;
  private readonly aiConsent: boolean;

  constructor(
    apiClient: InkSentryApiClient,
    extractTab: PageExtractorFn = extractTabViaChromeScripting,
    aiConsent = false,
  ) {
    this.apiClient = apiClient;
    this.extractTab = extractTab;
    this.aiConsent = aiConsent;
  }

  async scanUrl(
    rawUrl: string,
    sourceContext: "whatsapp" | "sms" | "email" | "social_media" | "web" | "other" = "web",
    historySource: "link" | "manual" = "link",
    onStage?: ScanStageCallback,
  ) {
    onStage?.("source");
    const check = validateClientUrl(rawUrl);
    if (!check.valid || !check.normalizedCandidate) {
      throw new ApiClientError("validation_error", check.error ?? "Invalid URL.");
    }

    onStage?.("verification");
    const report = await this.apiClient.analyzeUrl({
      url: check.normalizedCandidate,
      source_context: sourceContext,
      consent_granted: true,
    });

    await appendScanHistory({
      scanId: report.scan_id,
      inputLabel: domainLabelFromUrl(check.normalizedCandidate),
      status: report.status,
      checkedAt: report.checked_at,
      source: historySource,
    });

    return { kind: "link_scan" as const, report };
  }

  private async extractWithOptionalOriginGrant(
    tabId: number,
    tabUrl?: string | null,
  ): Promise<ExtractedPagePayload> {
    try {
      return await this.extractTab(tabId);
    } catch (err) {
      const initialMsg = err instanceof Error ? err.message : "Permission denied or extraction failed.";
      const isHostAccessError =
        /cannot access contents|extension manifest must request permission|missing host permission/i.test(
          initialMsg,
        );
      if (
        isHostAccessError &&
        tabUrl &&
        typeof chrome !== "undefined" &&
        typeof chrome.permissions?.request === "function"
      ) {
        const check = validateClientUrl(tabUrl);
        if (check.valid && check.normalizedCandidate) {
          const parsed = new URL(check.normalizedCandidate);
          if (parsed.protocol === "https:") {
            const granted = await chrome.permissions.request({
              origins: [`${parsed.origin}/*`],
            });
            if (!granted) {
              throw new ApiClientError(
                "validation_error",
                `Site access for ${parsed.host} was not granted. Click the inkSentry toolbar icon on this tab or allow access when prompted, or use Manual Scan.`,
              );
            }
            try {
              return await this.extractTab(tabId);
            } catch (retryErr) {
              const retryMsg =
                retryErr instanceof Error ? retryErr.message : "Permission denied or extraction failed.";
              throw new ApiClientError(
                "validation_error",
                `Unable to extract page content (${retryMsg}). Use Manual Scan as a fallback.`,
              );
            }
          }
        }
      }
      throw new ApiClientError(
        "validation_error",
        `Unable to extract page content (${initialMsg}). Use Manual Scan as a fallback.`,
      );
    }
  }

  async scanCurrentPage(
    tabId: number,
    tabUrl?: string | null,
    onStage?: ScanStageCallback,
  ): Promise<PageScanOutcome> {
    if (isRestrictedBrowserUrl(tabUrl)) {
      throw new ApiClientError(
        "validation_error",
        "This browser or restricted page cannot be inspected via content scripts. Use Manual Scan to paste a URL or text instead.",
      );
    }

    onStage?.("source");
    const extracted = await this.extractWithOptionalOriginGrant(tabId, tabUrl);

    if (
      !extracted.textContent.trim() &&
      extracted.extractedLinks.length === 0 &&
      !validateClientUrl(extracted.pageUrl).valid
    ) {
      throw new ApiClientError(
        "validation_error",
        "Page appears empty or unreadable. Try Manual Scan to submit a specific URL or text.",
      );
    }

    onStage?.("content");
    const urlCheck = validateClientUrl(extracted.pageUrl);
    if (!urlCheck.valid || !urlCheck.normalizedCandidate) {
      throw new ApiClientError(
        "validation_error",
        urlCheck.error ?? "Current tab URL is not an inspectable http/https address.",
      );
    }

    // Submit full page envelope to Stage 3 POST /api/v1/analyze
    const envelope: ContentEnvelope = {
      input_type: "page",
      provenance: {
        source: "browser_page",
        platform_hint: extracted.detectedContext,
        page_url: urlCheck.normalizedCandidate,
        page_title: sanitizeSingleLine(extracted.pageTitle, 500) || null,
      },
      consent: {
        user_initiated: true,
        consent_granted: true,
        consent_scope: "on_demand_scan",
      },
      ai_consent: this.aiConsent,
      primary_url: urlCheck.normalizedCandidate,
      title: sanitizeSingleLine(extracted.pageTitle, 500) || null,
      text_content: extracted.textContent || null,
      sender_email: extracted.senderEmail ?? null,
      extracted_links: extracted.extractedLinks.slice(0, 50),
      metadata: {
        detected_context: extracted.detectedContext,
        visible_text_chars: String(extracted.textLength),
        ...(extracted.senderEmail ? { identity_source: "gmail_dom_sender" } : {}),
        ...(extracted.senderName ? { sender_name: extracted.senderName } : {}),
        ...(extracted.accountOwnerRedacted ? { account_owner_redacted: "true" } : {}),
      },
    };

    onStage?.("verification");
    const primaryReport = await this.apiClient.analyzeEnvelope(envelope);

    await appendScanHistory({
      scanId: primaryReport.scan_id,
      inputLabel: sanitizeSingleLine(extracted.pageTitle, 60) || domainLabelFromUrl(extracted.pageUrl),
      status: primaryReport.status,
      checkedAt: primaryReport.checked_at,
      source: "page",
    });

    return {
      kind: "page_scan",
      extracted,
      primaryReport,
      sampledLinkReports: [],
      stageNotice: "",
    };
  }

  async submitManualScan(
    rawInput: string,
    onStage?: ScanStageCallback,
  ): Promise<ScanOutcome> {
    const classified = classifyManualInput(rawInput);
    if (classified.mode === "empty") {
      throw new ApiClientError(
        "validation_error",
        "Enter a URL or paste suspicious message/opportunity text before scanning.",
      );
    }

    if (classified.mode === "url" && classified.url) {
      return this.scanUrl(classified.url, "other", "manual", onStage);
    }

    onStage?.("content");
    const sanitized = sanitizeVisibleText(rawInput, MAX_MANUAL_TEXT_LENGTH);
    const envelope: ContentEnvelope = {
      input_type: "text",
      provenance: {
        source: "manual_paste",
      },
      consent: {
        user_initiated: true,
        consent_granted: true,
        consent_scope: "on_demand_scan",
      },
      ai_consent: this.aiConsent,
      text_content: sanitized.text,
    };

    try {
      onStage?.("verification");
      const report = await this.apiClient.analyzeEnvelope(envelope);
      await appendScanHistory({
        scanId: report.scan_id,
        inputLabel:
          report.claims.claimed_company ||
          report.claims.role_title ||
          report.context_category,
        status: report.status,
        checkedAt: report.checked_at,
        source: "manual",
      });
      return { kind: "link_scan", report };
    } catch (err) {
      if (err instanceof ApiClientError && err.kind === "unsupported_stage") {
        const outcome: UnsupportedManualOutcome = {
          kind: "unsupported_manual",
          detectedCategory: "general_suspicious_content",
          message: err.message,
          extractedUrls: classified.embeddedUrls,
          backendErrorCode: err.backendCode,
        };
        return outcome;
      }
      throw err;
    }
  }
}
