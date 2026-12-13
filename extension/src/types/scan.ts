import type { ContextCategory, ExtractedLinkHint, RiskReportResponse, RiskStatus } from "./api";

export type ThemeMode = "system" | "light" | "dark";

export interface ExtensionSettings {
  backendBaseUrl: string;
  apiToken: string;
  requestTimeoutMs: number;
  themeMode: ThemeMode;
  aiConsent: boolean;
}

export const DEFAULT_EXTENSION_SETTINGS: ExtensionSettings = {
  backendBaseUrl: "http://127.0.0.1:8000",
  apiToken: "",
  requestTimeoutMs: 15_000,
  themeMode: "system",
  aiConsent: false,
};

export interface ExtractedPagePayload {
  pageUrl: string;
  pageTitle: string;
  textContent: string;
  textLength: number;
  textTruncated: boolean;
  extractedLinks: ExtractedLinkHint[];
  detectedContext: ContextCategory;
  senderEmail?: string | null;
  senderName?: string | null;
  accountOwnerRedacted?: boolean;
}

export interface LinkedUrlReportSummary {
  url: string;
  anchorText: string | null;
  report: RiskReportResponse | null;
  errorMessage: string | null;
}

export interface PageScanOutcome {
  kind: "page_scan";
  extracted: ExtractedPagePayload;
  primaryReport: RiskReportResponse;
  sampledLinkReports: LinkedUrlReportSummary[];
  stageNotice: string;
}

export interface LinkScanOutcome {
  kind: "link_scan";
  report: RiskReportResponse;
}

export interface UnsupportedManualOutcome {
  kind: "unsupported_manual";
  detectedCategory: ContextCategory;
  message: string;
  extractedUrls: string[];
  backendErrorCode: string | null;
}

export type ScanOutcome = PageScanOutcome | LinkScanOutcome | UnsupportedManualOutcome;

export interface PendingContextAction {
  actionType: "link" | "selection";
  payload: string;
  pageUrl: string | null;
  createdAt: number;
}

export interface ScanHistoryItem {
  scanId: string;
  inputLabel: string;
  status: RiskStatus;
  checkedAt: string;
  source: "page" | "link" | "manual";
}
