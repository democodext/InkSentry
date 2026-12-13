import type { ContextCategory } from "../types/api";
import type { ExtractedPagePayload } from "../types/scan";
import { sanitizeSingleLine, sanitizeVisibleText } from "../utils/sanitization";
import { MAX_PAGE_TEXT_LENGTH } from "../utils/validation";
import { extractVisibleLinks } from "./link-extractor";

const EXCLUDED_TAGS = new Set([
  "SCRIPT",
  "STYLE",
  "NOSCRIPT",
  "TEMPLATE",
  "SVG",
  "IFRAME",
  "OBJECT",
  "EMBED",
]);

const BLOCK_OR_BREAK_TAGS = new Set([
  "ADDRESS",
  "ARTICLE",
  "ASIDE",
  "BLOCKQUOTE",
  "BR",
  "DD",
  "DIV",
  "DL",
  "DT",
  "FIELDSET",
  "FIGCAPTION",
  "FIGURE",
  "FOOTER",
  "FORM",
  "H1",
  "H2",
  "H3",
  "H4",
  "H5",
  "H6",
  "HEADER",
  "HR",
  "LI",
  "MAIN",
  "NAV",
  "OL",
  "P",
  "PRE",
  "SECTION",
  "TABLE",
  "TR",
  "UL",
]);

const CELL_OR_INLINE_BOUNDARY_TAGS = new Set(["TD", "TH", "SPAN", "A", "BUTTON", "LABEL"]);

const INTERNSHIP_RE = /\b(internship|stipend|trainee|summer\s+program|campus\s+ambassador|hiring\s+interns?|intern\s+(?:role|opening|position|offer))\b/i;
const STRONG_JOB_RE = /\b(job\s+opening|job\s+description|about\s+the\s+role|we\s+are\s+hiring|now\s+hiring|apply\s+now)\b/i;
const WEAK_JOB_RE = /\b(hiring|salary|compensation|full[- ]time|responsibilities|qualifications|requirements)\b/gi;
const ARTICLE_OR_PLAYBOOK_RE = /\b(playbook|case\s+study|framework|benchmark|lessons?\s+learned|newsletter)\b/i;
const RECRUIT_RE = /\b(recruiter|shortlisted|hr\s+team|offer\s+letter|guaranteed\s+selection)\b/i;
const REFERRAL_PROGRAM_RE = /\b(referral\s+(?:program|reward|bonus|campaign|code|link)|refer\s+(?:a\s+friend|your\s+friends|and\s+earn)|per\s+successful\s+(?:referral|enrol(?:l)?ment)|for\s+every\s+successful\s+referral)\b/i;
const PAID_TRAINING_RE = /\b((?:training|certification|upskilling|coaching|workshop)\s+(?:program|course|bootcamp|cohort|batch)|(?:total\s+)?(?:program|course|tuition|enrol(?:l)?ment|training)\s+fee|remaining\s+.{0,15}payable\s+later|syllabus|curriculum)\b/i;
const EDU_PROMO_RE = /\b(enrol(?:l)?\s+now|learn\s+skills|masterclass|certification\s+course|career\s+bootcamp)\b/i;
const EVENT_BOOKING_RE = /\b(booking\s+confirm(?:ed|ation)|booking\s+(?:id|ref|reference|number|details|summary|status)|(?:your\s+)?(?:booking|reservation|ticket|seat|registration)\s+(?:is|are)\s+confirmed|confirmed\s+(?:booking|reservation|tickets?|seats?|registration)|reservation\s+confirm(?:ed|ation)|ticket(?:s)?\s+(?:confirm(?:ed|ation)|booked|issued|details|summary)|(?:registration|booking)\s+(?:successful|completed?)|(?:registration|ticket|pass|attendee|seat|pnr|confirmation)\s*(?:id|code|number|no\.?|#)|event\s+(?:pass|ticket|booking|confirmation|itinerary|date|time|location|details|summary)|(?:e-?ticket|m-?ticket|entry\s+pass|boarding\s+pass|show\s+time|doors\s+open)|(?:download|view|show)\s+(?:your\s+)?(?:e-?)?ticket|thank\s+you\s+for\s+(?:booking|registering)|booked\s+(?:on|via|successfully)|seat\s+(?:number|no\.?|assigned|confirmed)|admit\s+one|rsvp\s+confirm(?:ed|ation)|add\s+to\s+(?:google\s+)?calendar|venue)\b/i;
const TRANSACTIONAL_RE = /\b(order\s*#|order\s+confirm(?:ed|ation)|tax\s+invoice|payment\s+receipt|tracking\s+number|out\s+for\s+delivery|subscription\s+renewal)\b/i;
const NEWSLETTER_RE = /\b(unsubscribe|weekly\s+digest|monthly\s+newsletter|view\s+in\s+browser|manage\s+(?:your\s+)?preferences)\b/i;
const MARKETING_RE = /\b(\d+%\s+off|promo\s+code|coupon\s+code|flash\s+sale|limited[- ]time\s+offer|shop\s+now)\b/i;
const WEBMAIL_HOSTS = new Set([
  "mail.google.com",
  "outlook.live.com",
  "outlook.office.com",
  "outlook.office365.com",
  "mail.yahoo.com",
  "mail.proton.me",
  "proton.me",
]);

export function isWebmailUrl(pageUrl: string): boolean {
  try {
    return WEBMAIL_HOSTS.has(new URL(pageUrl).hostname.toLowerCase());
  } catch {
    return false;
  }
}

export function detectPageContextCategory(
  title: string,
  visibleText: string,
  pageUrl = "",
): ContextCategory {
  const combined = `${title}\n${visibleText.slice(0, 12000)}`;
  const hasIntern = INTERNSHIP_RE.test(combined);
  const hasRecruit = RECRUIT_RE.test(combined);
  const weakJobHits = combined.match(WEAK_JOB_RE)?.length ?? 0;
  const isPlaybookOrArticle = ARTICLE_OR_PLAYBOOK_RE.test(combined) && !STRONG_JOB_RE.test(combined);
  const hasJob = !isPlaybookOrArticle && (STRONG_JOB_RE.test(combined) || weakJobHits >= 2);

  if (EVENT_BOOKING_RE.test(combined) && !hasIntern && !hasRecruit) {
    return "event_confirmation";
  }
  if (TRANSACTIONAL_RE.test(combined) && !hasIntern && !hasRecruit) {
    return "transactional_email";
  }
  if (REFERRAL_PROGRAM_RE.test(combined) && !hasRecruit && !hasJob) {
    return "referral_program";
  }
  if (PAID_TRAINING_RE.test(combined) && !hasRecruit && !hasJob) {
    return "paid_training_program";
  }
  if (NEWSLETTER_RE.test(combined) && !hasIntern && !hasRecruit && !hasJob) {
    return "newsletter";
  }
  if (MARKETING_RE.test(combined) && !hasIntern && !hasRecruit && !hasJob) {
    return "marketing_message";
  }
  if (EDU_PROMO_RE.test(combined) && !hasIntern && !hasRecruit && !hasJob) {
    return "educational_promotion";
  }

  if (hasIntern) return "internship_opportunity";
  if (hasRecruit) return "recruitment_message";
  if (hasJob) return "job_opportunity";

  if (isWebmailUrl(pageUrl)) {
    if (/\b(inbox|starred|snoozed|drafts|compose)\b/i.test(combined)) {
      return "email_inbox";
    }
    return "email";
  }

  return "website";
}

function isElementHidden(el: Element, doc: Document): boolean {
  const tag = el.tagName.toUpperCase();
  if (EXCLUDED_TAGS.has(tag)) return true;

  if (el.hasAttribute("hidden") || el.getAttribute("aria-hidden") === "true") {
    return true;
  }

  if (tag === "INPUT") {
    const inputType = (el.getAttribute("type") ?? "").toLowerCase();
    if (inputType === "password" || inputType === "hidden") return true;
  }

  const inline = (el.getAttribute("style") ?? "").toLowerCase().replace(/\s+/g, "");
  if (inline.includes("display:none") || inline.includes("visibility:hidden")) {
    return true;
  }

  const view = doc.defaultView;
  if (view && typeof view.getComputedStyle === "function") {
    const style = view.getComputedStyle(el);
    if (style.display === "none" || style.visibility === "hidden") {
      return true;
    }
  }
  return false;
}

function appendVisibleFromNode(node: Node, doc: Document, parts: string[]): void {
  if (node.nodeType === 3) {
    const txt = node.nodeValue ?? "";
    if (txt) parts.push(txt);
    return;
  }
  if (node.nodeType !== 1) return;

  const el = node as Element;
  if (isElementHidden(el, doc)) return;

  const tag = el.tagName.toUpperCase();
  if (tag === "BR" || tag === "HR") {
    parts.push("\n");
    return;
  }

  const isBlock = BLOCK_OR_BREAK_TAGS.has(tag);
  const needsSpace = !isBlock && CELL_OR_INLINE_BOUNDARY_TAGS.has(tag);
  if (isBlock) parts.push("\n");
  else if (needsSpace) parts.push(" ");

  for (const child of Array.from(el.childNodes)) {
    appendVisibleFromNode(child, doc, parts);
  }

  if (isBlock) parts.push("\n");
  else if (needsSpace) parts.push(" ");
}

function isSocialFeedHost(pageUrl: string): boolean {
  try {
    const host = new URL(pageUrl).hostname.toLowerCase();
    return host === "linkedin.com" || host.endsWith(".linkedin.com");
  } catch {
    return false;
  }
}

function collectVisibleText(doc: Document, pageUrl: string): string {
  // On webmail apps and noisy social feeds (Gmail, Outlook, LinkedIn), prioritize main content
  // so navigation chrome ("Jobs", "Messaging") does not trigger false opportunity classifications.
  let root: Element | null = null;
  if (isWebmailUrl(pageUrl) || isSocialFeedHost(pageUrl)) {
    const main = doc.querySelector('[role="main"], main');
    if (main && !isElementHidden(main, doc)) {
      const mainParts: string[] = [];
      appendVisibleFromNode(main, doc, mainParts);
      const mainText = mainParts.join("").trim();
      if (mainText.length >= 25) {
        return mainText;
      }
    }
  }

  root = doc.body ?? doc.documentElement;
  if (!root) return "";

  const parts: string[] = [];
  appendVisibleFromNode(root, doc, parts);
  return parts.join("");
}

const TITLE_EMAIL_RE = /\b([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\b/;

interface WebmailIdentityMeta {
  senderEmail: string | null;
  senderName: string | null;
  accountOwnerEmail: string | null;
}

function extractWebmailIdentity(doc: Document, rawTitle: string, pageUrl: string): WebmailIdentityMeta {
  if (!isWebmailUrl(pageUrl)) {
    return { senderEmail: null, senderName: null, accountOwnerEmail: null };
  }

  let accountOwnerEmail: string | null = null;
  const accountPill = doc.querySelector('[aria-label*="Google Account:"], [aria-label*="Account Manager"]');
  const pillLabel = accountPill?.getAttribute("aria-label") ?? "";
  const pillMatch = pillLabel.match(TITLE_EMAIL_RE);
  if (pillMatch?.[1]) {
    accountOwnerEmail = pillMatch[1].toLowerCase();
  }
  if (!accountOwnerEmail) {
    const titleOwnerMatch = rawTitle.match(/\s[-|—]\s*([A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,})\s*[-|—]\s*(?:Gmail|Outlook|Yahoo)/i);
    if (titleOwnerMatch?.[1]) {
      accountOwnerEmail = titleOwnerMatch[1].toLowerCase();
    }
  }

  // Extract actual outer sender from reliable Gmail/webmail header DOM metadata inside [role="main"],
  // explicitly ignoring Gmail recipient nodes (.g2) and the logged-in account owner.
  let senderEmail: string | null = null;
  let senderName: string | null = null;
  const main = doc.querySelector('[role="main"]');
  if (main) {
    const senderNode =
      main.querySelector("span.gD[email], h3 [email]") ??
      main.querySelector('[data-message-id] .gE [email]:not(.g2), [email]:not(.g2)');
    if (senderNode) {
      const candidate = (senderNode.getAttribute("email") ?? "").trim().toLowerCase();
      if (candidate && candidate.includes("@") && candidate !== accountOwnerEmail) {
        senderEmail = candidate;
        const rawName = (senderNode.getAttribute("name") ?? senderNode.textContent ?? "").trim();
        if (rawName && !rawName.includes("@")) {
          senderName = sanitizeSingleLine(rawName, 120) || null;
        }
      }
    }
  }

  return { senderEmail, senderName, accountOwnerEmail };
}

export function extractPageSnapshot(doc: Document, pageUrl: string): ExtractedPagePayload {
  const rawTitle = sanitizeSingleLine(doc.title, 500);
  const identity = extractWebmailIdentity(doc, rawTitle, pageUrl);

  // Strip logged-in webmail account owner email from title before leaving the browser.
  let pageTitle = rawTitle;
  let accountOwnerRedacted = false;
  if (identity.accountOwnerEmail) {
    const escaped = identity.accountOwnerEmail.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    pageTitle = rawTitle.replace(new RegExp(escaped, "gi"), "[ACCOUNT_OWNER]");
    accountOwnerRedacted = true;
  }

  const rawVisible = collectVisibleText(doc, pageUrl);
  const sanitized = sanitizeVisibleText(rawVisible, MAX_PAGE_TEXT_LENGTH);
  const extractedLinks = extractVisibleLinks(doc, pageUrl);
  const detectedContext = detectPageContextCategory(pageTitle, sanitized.text, pageUrl);

  return {
    pageUrl,
    pageTitle,
    textContent: sanitized.text,
    textLength: sanitized.originalLength,
    textTruncated: sanitized.truncated,
    extractedLinks,
    detectedContext,
    senderEmail: identity.senderEmail,
    senderName: identity.senderName,
    accountOwnerRedacted,
  };
}

// Expose deterministic entrypoint for chrome.scripting.executeScript invocation.
declare global {
  // eslint-disable-next-line no-var
  var __inkSentryExtractPage: (() => ExtractedPagePayload) | undefined;
}

if (typeof document !== "undefined" && typeof window !== "undefined") {
  globalThis.__inkSentryExtractPage = () => extractPageSnapshot(document, window.location.href);
}
