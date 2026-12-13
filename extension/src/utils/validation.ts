export const MAX_URL_LENGTH = 2048;
export const MAX_PAGE_TEXT_LENGTH = 15_000;
export const MAX_MANUAL_TEXT_LENGTH = 30_000;

export interface UrlValidationResult {
  valid: boolean;
  normalizedCandidate: string | null;
  error: string | null;
}

const RESTRICTED_PREFIXES = [
  "chrome://",
  "chrome-extension://",
  "edge://",
  "about:",
  "view-source:",
  "devtools://",
  "file://",
];

const URL_IN_TEXT_RE = /https?:\/\/[^\s<>"'`)\]]+/gi;

export function refangClientUrl(raw: string): string {
  let candidate = raw.trim();
  candidate = candidate.replace(/^hxxps:\/\//i, "https://");
  candidate = candidate.replace(/^hxxp:\/\//i, "http://");
  if (candidate.includes("://")) {
    const idx = candidate.indexOf("://");
    const scheme = candidate.slice(0, idx);
    const rest = candidate.slice(idx + 3);
    const sepMatch = rest.search(/[/?#]/);
    const splitAt = sepMatch === -1 ? rest.length : sepMatch;
    const authority = rest.slice(0, splitAt).replaceAll("[.]", ".").replaceAll("(.)", ".");
    candidate = `${scheme}://${authority}${rest.slice(splitAt)}`;
  }
  return candidate;
}

export function validateClientUrl(raw: string): UrlValidationResult {
  const trimmed = raw.trim();
  if (!trimmed) {
    return { valid: false, normalizedCandidate: null, error: "Please enter a URL to scan." };
  }
  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      normalizedCandidate: null,
      error: `URL exceeds the ${MAX_URL_LENGTH}-character maximum.`,
    };
  }
  if (/[\x00-\x20\x7f\\]/.test(trimmed)) {
    return {
      valid: false,
      normalizedCandidate: null,
      error: "URL contains whitespace or disallowed control characters.",
    };
  }

  const refanged = refangClientUrl(trimmed);
  let parsed: URL;
  try {
    parsed = new URL(refanged);
  } catch {
    return {
      valid: false,
      normalizedCandidate: null,
      error: "Enter a valid http:// or https:// URL.",
    };
  }

  const scheme = parsed.protocol.toLowerCase();
  if (scheme !== "http:" && scheme !== "https:") {
    return {
      valid: false,
      normalizedCandidate: null,
      error: `Unsupported scheme '${scheme}'. Only http:// and https:// URLs are supported.`,
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      normalizedCandidate: null,
      error: "URLs with embedded credentials (user:pass@) are rejected for safety.",
    };
  }

  if (!parsed.hostname) {
    return {
      valid: false,
      normalizedCandidate: null,
      error: "URL must include a valid hostname.",
    };
  }

  return {
    valid: true,
    normalizedCandidate: refanged,
    error: null,
  };
}

export function isRestrictedBrowserUrl(url: string | null | undefined): boolean {
  if (!url) return false;
  const lower = url.trim().toLowerCase();
  if (!lower) return false;
  if (RESTRICTED_PREFIXES.some((prefix) => lower.startsWith(prefix))) {
    return true;
  }
  if (
    lower.startsWith("https://chromewebstore.google.com") ||
    lower.startsWith("https://chrome.google.com/webstore") ||
    lower.startsWith("https://microsoftedge.microsoft.com/addons")
  ) {
    return true;
  }
  return false;
}

export interface ActiveTabDisplayStatus {
  kind: "no_tab" | "restricted" | "metadata_unavailable" | "inspectable";
  pageRestricted: boolean;
  hostDisplay: string;
}

export function classifyActiveTab(
  tabId: number | null,
  url: string | null | undefined,
): ActiveTabDisplayStatus {
  if (tabId === null) {
    return {
      kind: "no_tab",
      pageRestricted: false,
      hostDisplay: "Select a browser tab",
    };
  }
  const trimmed = (url ?? "").trim();
  if (!trimmed) {
    return {
      kind: "metadata_unavailable",
      pageRestricted: false,
      hostDisplay: "Active tab — click Scan This Page",
    };
  }
  if (isRestrictedBrowserUrl(trimmed)) {
    let restrictedLabel = "Restricted browser page";
    try {
      const parsed = new URL(trimmed);
      restrictedLabel = parsed.host
        ? `Restricted (${parsed.protocol}//${parsed.host})`
        : `Restricted (${parsed.protocol})`;
    } catch {
      restrictedLabel = "Restricted browser page";
    }
    return {
      kind: "restricted",
      pageRestricted: true,
      hostDisplay: restrictedLabel,
    };
  }
  let hostDisplay = trimmed;
  try {
    const parsed = new URL(trimmed);
    hostDisplay = parsed.host || trimmed;
  } catch {
    hostDisplay = trimmed;
  }
  return {
    kind: "inspectable",
    pageRestricted: false,
    hostDisplay,
  };
}

export function extractUrlsFromText(text: string, limit = 10): string[] {
  const matches = text.match(URL_IN_TEXT_RE) ?? [];
  const unique: string[] = [];
  for (const m of matches) {
    const cleaned = m.replace(/[.,;:!?]+$/, "");
    const check = validateClientUrl(cleaned);
    if (check.valid && check.normalizedCandidate && !unique.includes(check.normalizedCandidate)) {
      unique.push(check.normalizedCandidate);
      if (unique.length >= limit) break;
    }
  }
  return unique;
}

export function classifyManualInput(rawText: string): {
  mode: "url" | "non_url_text" | "empty";
  url?: string;
  embeddedUrls: string[];
} {
  const trimmed = rawText.trim();
  if (!trimmed) {
    return { mode: "empty", embeddedUrls: [] };
  }

  if (!/\s/.test(trimmed)) {
    const urlCheck = validateClientUrl(trimmed);
    if (urlCheck.valid && urlCheck.normalizedCandidate) {
      return {
        mode: "url",
        url: urlCheck.normalizedCandidate,
        embeddedUrls: [urlCheck.normalizedCandidate],
      };
    }
  }

  return {
    mode: "non_url_text",
    embeddedUrls: extractUrlsFromText(trimmed, 10),
  };
}

export function normalizeBackendUrl(rawUrl: string): string {
  const trimmed = rawUrl.trim().replace(/\/+$/, "");
  const parsed = new URL(trimmed);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error("Backend URL must use http:// or https://.");
  }
  const host = parsed.hostname.toLowerCase();
  const isLocal = host === "127.0.0.1" || host === "localhost" || host === "[::1]" || host === "::1";
  if (parsed.protocol === "http:" && !isLocal) {
    throw new Error("Remote backend URLs must use https:// to protect tokens and scan data.");
  }
  return `${parsed.protocol}//${parsed.host}`;
}
