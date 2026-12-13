const CONTROL_CHARS_RE = /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/g;
const MULTI_SPACE_RE = /[ \t]{2,}/g;
const MULTI_NEWLINE_RE = /\n{3,}/g;

export interface SanitizedTextResult {
  text: string;
  truncated: boolean;
  originalLength: number;
}

export function sanitizeVisibleText(raw: string, maxChars: number): SanitizedTextResult {
  const withoutControls = raw.replace(CONTROL_CHARS_RE, "");
  const normalizedLines = withoutControls
    .replace(/\r\n?/g, "\n")
    .split("\n")
    .map((line) => line.replace(MULTI_SPACE_RE, " ").trim())
    .join("\n")
    .replace(MULTI_NEWLINE_RE, "\n\n")
    .trim();

  const originalLength = normalizedLines.length;
  if (originalLength <= maxChars) {
    return { text: normalizedLines, truncated: false, originalLength };
  }
  return {
    text: normalizedLines.slice(0, maxChars).trimEnd(),
    truncated: true,
    originalLength,
  };
}

export function sanitizeSingleLine(raw: string | null | undefined, maxChars: number): string {
  if (!raw) return "";
  const cleaned = raw.replace(CONTROL_CHARS_RE, " ").replace(/\s+/g, " ").trim();
  return cleaned.length <= maxChars ? cleaned : cleaned.slice(0, maxChars).trimEnd();
}

export function safeLogEvent(event: string, meta?: Record<string, string | number | boolean>): void {
  // Never log raw URLs, tokens, email bodies, or user-submitted content.
  if (typeof console !== "undefined" && typeof console.info === "function") {
    console.info(`[inkSentry] ${event}`, meta ?? {});
  }
}

export function sanitizeHttpHref(raw: string | null | undefined): string | null {
  if (!raw) return null;
  try {
    const parsed = new URL(raw.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.toString();
    }
    return null;
  } catch {
    return null;
  }
}
