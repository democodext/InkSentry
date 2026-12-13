import type { ExtractedLinkHint } from "../types/api";
import { sanitizeSingleLine } from "../utils/sanitization";
import { validateClientUrl } from "../utils/validation";

const MAX_EXTRACTED_LINKS = 50;

function isAnchorHidden(anchor: Element, doc: Document): boolean {
  if (anchor.closest("[hidden], [aria-hidden='true'], script, style, noscript, template")) {
    return true;
  }
  const view = doc.defaultView;
  if (view && typeof view.getComputedStyle === "function") {
    const style = view.getComputedStyle(anchor);
    if (style.display === "none" || style.visibility === "hidden") {
      return true;
    }
  }
  return false;
}

export function extractVisibleLinks(
  doc: Document,
  pageUrl: string,
  maxLinks = MAX_EXTRACTED_LINKS,
): ExtractedLinkHint[] {
  const mainContainer = doc.querySelector('[role="main"]');
  const primaryAnchors = mainContainer ? Array.from(mainContainer.querySelectorAll("a[href]")) : [];
  const allAnchors = Array.from(doc.querySelectorAll("a[href]"));
  const anchors = primaryAnchors.length > 0 ? [...primaryAnchors, ...allAnchors] : allAnchors;
  const seen = new Set<string>();
  const results: ExtractedLinkHint[] = [];

  for (const anchor of anchors) {
    if (results.length >= maxLinks) break;
    if (isAnchorHidden(anchor, doc)) continue;

    const rawHref = anchor.getAttribute("href")?.trim() ?? "";
    if (!rawHref || rawHref.startsWith("#")) continue;

    let resolved: string;
    try {
      resolved = new URL(rawHref, pageUrl).toString();
    } catch {
      continue;
    }

    const validation = validateClientUrl(resolved);
    if (!validation.valid || !validation.normalizedCandidate) continue;
    if (seen.has(validation.normalizedCandidate)) continue;

    seen.add(validation.normalizedCandidate);
    const anchorText = sanitizeSingleLine(anchor.textContent, 300) || null;
    results.push({
      url: validation.normalizedCandidate,
      anchor_text: anchorText,
    });
  }

  return results;
}
