import type {
  FindingDTO,
  InputType,
  RiskReportResponse,
  RiskStatus,
} from "../../types/api";
import { getMainExplanation } from "./evidence-helpers";

export type LiveScanStage = "idle" | "source" | "content" | "verification";

export type PipelineStepState = "idle" | "active" | "done" | "skipped";

export interface PipelineStepItem {
  id: "source" | "content" | "verification" | "risk" | "result";
  label: string;
  sublabel: string;
  state: PipelineStepState;
}

export interface PipelineDerivation {
  steps: PipelineStepItem[];
  headerLabel: string;
  headerIdle: boolean;
  caption: string | null;
}

export type BreakdownDimensionId =
  | "links"
  | "threat_intel"
  | "content"
  | "organization"
  | "financial"
  | "sender";

export type BreakdownTone = "clean" | "warn" | "risk" | "neutral";

export interface RiskBreakdownItem {
  id: BreakdownDimensionId;
  label: string;
  value: string;
  tone: BreakdownTone;
}

export type ScanCompletionStatus =
  | "completed"
  | "partially_checked"
  | "unable_to_verify"
  | "not_checked";

export interface ScanCompletionSummary {
  status: ScanCompletionStatus;
  label: string;
  tone: "clean" | "warn" | "neutral";
  notCheckedItems: string[];
  unableItems: string[];
  caption: string | null;
}

const HUMAN_CHECK_LABELS: Record<string, string> = {
  threat_intel: "Threat intelligence",
  threat_intelligence: "Threat intelligence",
  url_threat_intelligence: "Threat intelligence",
  dns: "Domain records",
  dns_lookup: "Domain records",
  rdap: "Domain age",
  rdap_domain_age: "Domain age",
  dns_rdap: "Domain records & age",
  redirect_inspection: "Redirect trace",
  redirect_analysis: "Redirect trace",
  safe_redirect_trace: "Redirect trace",
  email_headers: "Email headers",
  email_authentication: "Email headers",
  company_verification: "Organization verification",
  recruiter_verification: "Sender verification",
  opportunity_verification: "Opportunity verification",
  url_scan: "Link reputation",
  document_ocr: "Document OCR",
  live_web_research: "Live web research",
  document_claim_correlation: "Claim verification",
};

const INTENTIONAL_CONTEXT_SKIPS = new Set([
  "ai_structured_extraction",
  "company_verification (skipped; non-recruitment context)",
  "recruiter_verification (skipped; no recruitment role claimed)",
  "url_pipeline (no application URLs found)",
]);

function stripCheckPrefixAndDetails(raw: string): { key: string; detail: string } {
  const withoutPipelinePrefix = raw.replace(/^url_pipeline:/i, "").trim();
  const parenMatch = withoutPipelinePrefix.match(/\(([^)]+)\)/);
  const detail = (parenMatch?.[1] ?? "").toLowerCase();
  const key = withoutPipelinePrefix.replace(/\s*\([^)]*\)\s*/g, " ").trim().toLowerCase();
  return { key, detail };
}

function formatHumanCheckName(raw: string): string {
  const { key } = stripCheckPrefixAndDetails(raw);
  if (HUMAN_CHECK_LABELS[key]) {
    return HUMAN_CHECK_LABELS[key];
  }
  return key
    .replace(/_/g, " ")
    .replace(/\b\w/g, (ch) => ch.toUpperCase());
}

function isIntentionalNonFailureSkip(raw: string): boolean {
  const lower = raw.trim().toLowerCase();
  if (INTENTIONAL_CONTEXT_SKIPS.has(lower)) return true;
  if (lower.startsWith("ai_structured_extraction")) return true;
  if (lower.includes("skipped; non-recruitment")) return true;
  if (lower.includes("skipped; no recruitment")) return true;
  if (lower.includes("no application urls found")) return true;
  return false;
}

export function deriveScanCompletionSummary(
  report: RiskReportResponse,
): ScanCompletionSummary {
  const performed = report.checks_performed ?? [];
  const rawNotPerformed = (report.checks_not_performed ?? []).filter(Boolean);

  const notCheckedSet = new Set<string>();
  const unableSet = new Set<string>();

  for (const item of rawNotPerformed) {
    if (isIntentionalNonFailureSkip(item)) {
      continue;
    }
    const { detail } = stripCheckPrefixAndDetails(item);
    const label = formatHumanCheckName(item);
    if (
      detail.includes("failed") ||
      detail.includes("timed out") ||
      detail.includes("timeout")
    ) {
      unableSet.add(label);
    } else {
      notCheckedSet.add(label);
    }
  }

  const notCheckedItems = Array.from(notCheckedSet);
  const unableItems = Array.from(unableSet);

  if (performed.length === 0 && unableItems.length === 0) {
    return {
      status: "not_checked",
      label: "Not checked",
      tone: "neutral",
      notCheckedItems,
      unableItems,
      caption:
        notCheckedItems.length > 0
          ? `Not checked: ${notCheckedItems.join(", ")}.`
          : "No verification checks ran for this input.",
    };
  }

  if (
    report.status === "UNABLE TO VERIFY" ||
    (performed.length === 0 && unableItems.length > 0)
  ) {
    const combined = Array.from(new Set([...unableItems, ...notCheckedItems]));
    return {
      status: "unable_to_verify",
      label: "Unable to verify",
      tone: "neutral",
      notCheckedItems,
      unableItems,
      caption:
        combined.length > 0
          ? `Incomplete check: ${combined.slice(0, 3).join(", ")}${combined.length > 3 ? ", and more" : ""}.`
          : "Required verification checks could not confirm a reliable result.",
    };
  }

  if (unableItems.length > 0 || notCheckedItems.length > 0) {
    let caption = "";
    if (unableItems.length > 0 && notCheckedItems.length > 0) {
      caption = `Incomplete: ${unableItems.slice(0, 2).join(", ")}. Not checked: ${notCheckedItems.slice(0, 2).join(", ")}.`;
    } else if (unableItems.length > 0) {
      caption = `Incomplete check: ${unableItems.slice(0, 3).join(", ")}${unableItems.length > 3 ? ", and more" : ""}.`;
    } else {
      caption = `Not checked: ${notCheckedItems.slice(0, 3).join(", ")}${notCheckedItems.length > 3 ? ", and more" : ""}.`;
    }
    return {
      status: "partially_checked",
      label: "Partially checked",
      tone: "warn",
      notCheckedItems,
      unableItems,
      caption,
    };
  }

  return {
    status: "completed",
    label: "Completed",
    tone: "clean",
    notCheckedItems: [],
    unableItems: [],
    caption: "All applicable checks completed.",
  };
}

function sourceTypeShortLabel(
  inputType?: InputType | null,
  hasDocument?: boolean,
): string {
  if (hasDocument) return "Document";
  switch (inputType) {
    case "page":
      return "Webpage";
    case "url":
      return "Link";
    case "email":
      return "Email";
    case "text":
      return "Message";
    case "opportunity":
    case "job_opportunity":
    case "internship_opportunity":
    case "recruitment_message":
      return "Opportunity";
    default:
      return "Source";
  }
}

export function derivePipelineStages(
  phase: LiveScanStage,
  report?: RiskReportResponse | null,
  sourceHint?: string,
): PipelineDerivation {
  if (report) {
    const completion = deriveScanCompletionSummary(report);
    const performedLower = (report.checks_performed ?? []).map((c) => c.toLowerCase());
    const hasContentRan =
      report.status !== "UNABLE TO VERIFY" &&
      (performedLower.some(
        (c) =>
          c.includes("context_classification") ||
          c.includes("opportunity_extraction") ||
          c.includes("signal") ||
          c.includes("document"),
      ) ||
        Boolean(report.claims));

    const hasVerificationRan =
      (report.urls && report.urls.length > 0) ||
      performedLower.some(
        (c) =>
          c.includes("threat_intelligence") ||
          c.includes("dns_lookup") ||
          c.includes("safe_redirect_trace") ||
          c.includes("company_verification") ||
          c.includes("recruiter_verification") ||
          c.includes("email_auth"),
      );

    let verifState: PipelineStepState = "skipped";
    let verifSub = "Not checked";
    if (completion.status === "unable_to_verify") {
      verifState = hasVerificationRan ? "skipped" : "skipped";
      verifSub = "Unable to verify";
    } else if (completion.status === "partially_checked") {
      verifState = hasVerificationRan ? "done" : "skipped";
      verifSub = hasVerificationRan ? "Partial" : "Not checked";
    } else if (completion.status === "completed") {
      verifState = hasVerificationRan ? "done" : "skipped";
      verifSub = hasVerificationRan ? "Verified" : "Not checked";
    }

    const steps: PipelineStepItem[] = [
      {
        id: "source",
        label: "Source",
        sublabel: sourceTypeShortLabel(report.input_type, Boolean(report.document_analysis)),
        state: "done",
      },
      {
        id: "content",
        label: "Content",
        sublabel: hasContentRan ? "Analyzed" : "Unable to verify",
        state: hasContentRan ? "done" : "skipped",
      },
      {
        id: "verification",
        label: "Verification",
        sublabel: verifSub,
        state: verifState,
      },
      {
        id: "risk",
        label: "Risk Engine",
        sublabel:
          completion.status === "completed"
            ? "Evaluated"
            : completion.status === "unable_to_verify"
              ? "Limited"
              : "Partial",
        state: completion.status === "not_checked" ? "skipped" : "done",
      },
      {
        id: "result",
        label: "Result",
        sublabel: completion.label,
        state: completion.status === "completed" ? "done" : "skipped",
      },
    ];

    return {
      steps,
      headerLabel: completion.label,
      headerIdle: false,
      caption: completion.caption,
    };
  }

  if (phase === "source") {
    return {
      steps: [
        { id: "source", label: "Source", sublabel: sourceHint || "Reading", state: "active" },
        { id: "content", label: "Content", sublabel: "Queued", state: "idle" },
        { id: "verification", label: "Verification", sublabel: "Queued", state: "idle" },
        { id: "risk", label: "Risk Engine", sublabel: "Waiting", state: "idle" },
        { id: "result", label: "Result", sublabel: "Pending", state: "idle" },
      ],
      headerLabel: "Reading source...",
      headerIdle: false,
      caption: "Collecting visible content and links for inspection.",
    };
  }

  if (phase === "content") {
    return {
      steps: [
        { id: "source", label: "Source", sublabel: "Loaded", state: "done" },
        { id: "content", label: "Content", sublabel: "Analyzing", state: "active" },
        { id: "verification", label: "Verification", sublabel: "Queued", state: "idle" },
        { id: "risk", label: "Risk Engine", sublabel: "Waiting", state: "idle" },
        { id: "result", label: "Result", sublabel: "Pending", state: "idle" },
      ],
      headerLabel: "Analyzing content...",
      headerIdle: false,
      caption: "Identifying links, payment terms, and identity claims.",
    };
  }

  if (phase === "verification") {
    return {
      steps: [
        { id: "source", label: "Source", sublabel: "Loaded", state: "done" },
        { id: "content", label: "Content", sublabel: "Parsed", state: "done" },
        { id: "verification", label: "Verification", sublabel: "Checking", state: "active" },
        { id: "risk", label: "Risk Engine", sublabel: "Evaluating", state: "idle" },
        { id: "result", label: "Result", sublabel: "Pending", state: "idle" },
      ],
      headerLabel: "Verifying & scoring...",
      headerIdle: false,
      caption: "Checking link reputation, domain signals, and risk evidence.",
    };
  }

  return {
    steps: [
      { id: "source", label: "Source", sublabel: "Page / Link", state: "idle" },
      { id: "content", label: "Content", sublabel: "Signals", state: "idle" },
      { id: "verification", label: "Verification", sublabel: "Links & IDs", state: "idle" },
      { id: "risk", label: "Risk Engine", sublabel: "Evidence", state: "idle" },
      { id: "result", label: "Result", sublabel: "Report", state: "idle" },
    ],
    headerLabel: "5-step check",
    headerIdle: true,
    caption: "Inspects visible content, links, and sender claims before scoring risk.",
  };
}

export function getConciseVerdictExplanation(report: RiskReportResponse): string {
  const status = report.status as RiskStatus;
  const primary = report.findings[0]?.title;
  if (
    primary &&
    (status === "KNOWN MALICIOUS" || status === "HIGH RISK / SUSPICIOUS")
  ) {
    if (report.findings.length === 1) {
      return `${primary}. ${getMainExplanation(status)}`;
    }
    return `${report.findings.length} risk indicators were flagged, including ${primary.toLowerCase()}.`;
  }
  if (status === "NO KNOWN THREAT DETECTED") {
    const completion = deriveScanCompletionSummary(report);
    if (completion.status === "partially_checked" || completion.status === "not_checked") {
      return "No known threats were identified in the checks that completed, though some checks did not run. This does not guarantee safety.";
    }
  }
  return getMainExplanation(status);
}

export function getConciseRecommendedAction(report: RiskReportResponse): string {
  const raw = (report.recommended_action || "").trim();
  const explanation = getConciseVerdictExplanation(report);
  // Avoid repeating the exact explanation prefix verbatim if recommended_action echoes it
  if (
    raw &&
    explanation.includes("No known threats") &&
    /^No known threats were detected in the completed checks/i.test(raw)
  ) {
    const trimmed = raw
      .replace(/^No known threats were detected in the completed checks[.,]?\s*(?:but still\s+|and\s+)?/i, "")
      .trim();
    if (trimmed) {
      return trimmed.charAt(0).toUpperCase() + trimmed.slice(1);
    }
  }
  return raw;
}

export function formatPlainVerificationMethod(method: string): string {
  const normalized = method.trim().toLowerCase();
  if (normalized.includes("threat_intel") || normalized.includes("webrisk") || normalized.includes("urlhaus")) {
    return "Threat intelligence lookup";
  }
  if (normalized.includes("dns") || normalized.includes("rdap")) {
    return "Domain registration & DNS lookup";
  }
  if (normalized.includes("redirect")) {
    return "Redirect destination check";
  }
  if (normalized.includes("spf") || normalized.includes("dkim") || normalized.includes("dmarc") || normalized.includes("email_auth")) {
    return "Email header authentication";
  }
  if (normalized.includes("company")) {
    return "Organization domain check";
  }
  if (normalized.includes("recruiter") || normalized.includes("sender")) {
    return "Sender authorization check";
  }
  if (normalized.includes("financial") || normalized.includes("payment")) {
    return "Financial claim inspection";
  }
  return "Automated pattern and signal analysis";
}

function hasHighOrCriticalFinding(findings: FindingDTO[]): boolean {
  return findings.some((f) => f.severity === "high" || f.severity === "critical");
}

function hasMediumFinding(findings: FindingDTO[]): boolean {
  return findings.some((f) => f.severity === "medium");
}

export function buildRiskBreakdownItems(report: RiskReportResponse): RiskBreakdownItem[] {
  const items: RiskBreakdownItem[] = [];
  const performedLower = (report.checks_performed ?? []).map((c) => c.toLowerCase());
  const notPerformedLower = (report.checks_not_performed ?? []).map((c) => c.toLowerCase());

  const urlScans = report.urls ?? [];
  const linkFindings = report.findings.filter((f) => {
    const code = f.signal_code?.toLowerCase() ?? "";
    return (
      code.includes("url") ||
      code.includes("redirect") ||
      code.includes("domain") ||
      code.includes("lookalike") ||
      code.includes("dns")
    );
  });

  // 1. Link reputation (when URLs exist or URL scan ran/was attempted)
  const linkChecksAttempted =
    urlScans.length > 0 ||
    report.input_type === "url" ||
    performedLower.some((c) => c.includes("dns") || c.includes("redirect") || c.includes("url_normalization"));

  if (linkChecksAttempted || linkFindings.length > 0) {
    const allUrlsUnable =
      urlScans.length > 0 && urlScans.every((u) => u.url_status === "UNABLE TO VERIFY");
    const anyUrlMalicious = urlScans.some(
      (u) => u.url_status === "KNOWN MALICIOUS" || u.threat_intel_hits.length > 0,
    );
    const anyUrlSuspicious = urlScans.some((u) => u.url_status === "HIGH RISK / SUSPICIOUS");
    const anyUrlVerify = urlScans.some((u) => u.url_status === "NEEDS VERIFICATION");

    const redirFailed = notPerformedLower.some(
      (c) => c.includes("safe_redirect_trace") && (c.includes("failed") || c.includes("timed out")),
    );
    const tiCompleted = performedLower.some((c) => c.endsWith("threat_intelligence"));

    if (anyUrlMalicious || anyUrlSuspicious || hasHighOrCriticalFinding(linkFindings)) {
      items.push({
        id: "links",
        label: "Link reputation",
        value: anyUrlMalicious ? "Threat flagged" : "Warning",
        tone: "risk",
      });
    } else if (anyUrlVerify || hasMediumFinding(linkFindings)) {
      items.push({
        id: "links",
        label: "Link reputation",
        value: "Unverified",
        tone: "warn",
      });
    } else if (allUrlsUnable || report.status === "UNABLE TO VERIFY" || (redirFailed && !tiCompleted)) {
      items.push({
        id: "links",
        label: "Link reputation",
        value: "Unable to verify",
        tone: "neutral",
      });
    } else if (urlScans.length > 0) {
      items.push({
        id: "links",
        label: "Link reputation",
        value: "No known threat",
        tone: "clean",
      });
    } else {
      items.push({
        id: "links",
        label: "Link reputation",
        value: "Not checked",
        tone: "neutral",
      });
    }
  }

  // 2. Threat intelligence (explicit honest state whenever URLs or TI check apply)
  const tiRan = performedLower.some((c) => c.endsWith("threat_intelligence"));
  const tiEntryNotPerformed = notPerformedLower.find((c) => c.includes("threat_intelligence"));
  const tiHit = urlScans.some((u) => u.threat_intel_hits.length > 0);
  if (tiHit) {
    items.push({
      id: "threat_intel",
      label: "Threat intelligence",
      value: "Threat matched",
      tone: "risk",
    });
  } else if (tiRan) {
    items.push({
      id: "threat_intel",
      label: "Threat intelligence",
      value: "No known threat",
      tone: "clean",
    });
  } else if (tiEntryNotPerformed) {
    const isFailure =
      tiEntryNotPerformed.includes("failed") || tiEntryNotPerformed.includes("timed out");
    items.push({
      id: "threat_intel",
      label: "Threat intelligence",
      value: isFailure ? "Unable to verify" : "Not checked",
      tone: "neutral",
    });
  } else if (urlScans.length > 0 || report.input_type === "url") {
    items.push({
      id: "threat_intel",
      label: "Threat intelligence",
      value: "Not checked",
      tone: "neutral",
    });
  }

  // 3. Content analysis
  const contentFindings = report.findings.filter((f) => {
    const code = f.signal_code?.toLowerCase() ?? "";
    return (
      code.includes("scam") ||
      code.includes("phish") ||
      code.includes("urgency") ||
      code.includes("guaranteed") ||
      code.includes("sensitive") ||
      code.includes("doc") ||
      code.includes("impersonat")
    );
  });
  if (report.input_type !== "url" || contentFindings.length > 0) {
    if (hasHighOrCriticalFinding(contentFindings)) {
      items.push({
        id: "content",
        label: "Content analysis",
        value: "Warning",
        tone: "risk",
      });
    } else if (hasMediumFinding(contentFindings)) {
      items.push({
        id: "content",
        label: "Content analysis",
        value: "Warning",
        tone: "warn",
      });
    } else if (report.context_category === "unknown" || report.status === "UNABLE TO VERIFY") {
      items.push({
        id: "content",
        label: "Content analysis",
        value: "Unable to verify",
        tone: "neutral",
      });
    } else {
      items.push({
        id: "content",
        label: "Content analysis",
        value: "No known threat",
        tone: "clean",
      });
    }
  }

  // 4. Organization verification (when relevant)
  const cv = report.company_verification;
  if (cv || report.claims?.claimed_company || report.claims?.claimed_organization) {
    const st = (cv?.status ?? "").toUpperCase();
    if (st === "VERIFIED" || st === "CORROBORATED") {
      items.push({
        id: "organization",
        label: "Organization verification",
        value: "Verified",
        tone: "clean",
      });
    } else if (
      st === "CONTRADICTED" ||
      st.includes("MISMATCH") ||
      st.includes("IMPERSONAT") ||
      st.includes("CONFLICT")
    ) {
      items.push({
        id: "organization",
        label: "Organization verification",
        value: "Warning",
        tone: "risk",
      });
    } else if (st === "UNABLE_TO_VERIFY") {
      items.push({
        id: "organization",
        label: "Organization verification",
        value: "Unable to verify",
        tone: "neutral",
      });
    } else {
      items.push({
        id: "organization",
        label: "Organization verification",
        value: "Unverified",
        tone: "warn",
      });
    }
  }

  // 5. Financial risk (when relevant)
  const finClaims = report.claims?.financial_claims ?? [];
  const finRequests = report.claims?.financial_requests ?? [];
  const finFindings = report.findings.filter((f) => {
    const code = f.signal_code?.toLowerCase() ?? "";
    return (
      code.includes("fee") ||
      code.includes("payment") ||
      code.includes("financial") ||
      code.includes("deposit")
    );
  });
  if (finClaims.length > 0 || finRequests.length > 0 || finFindings.length > 0) {
    if (hasHighOrCriticalFinding(finFindings) || finRequests.length > 0) {
      items.push({
        id: "financial",
        label: "Financial risk",
        value: "Warning",
        tone: "risk",
      });
    } else if (finClaims.length > 0 || hasMediumFinding(finFindings)) {
      items.push({
        id: "financial",
        label: "Financial risk",
        value: "Unverified",
        tone: "warn",
      });
    } else {
      items.push({
        id: "financial",
        label: "Financial risk",
        value: "No known threat",
        tone: "clean",
      });
    }
  }

  // 6. Sender verification (when relevant)
  const rv = report.recruiter_verification;
  const emailAuth = report.email_auth;
  const senderFindings = report.findings.filter((f) => {
    const code = f.signal_code?.toLowerCase() ?? "";
    return (
      code.includes("sender") ||
      code.includes("recruiter") ||
      code.includes("email_auth") ||
      code.includes("spf") ||
      code.includes("dkim") ||
      code.includes("dmarc") ||
      code.includes("webmail")
    );
  });
  if (rv || emailAuth || senderFindings.length > 0) {
    const rvStatus = (rv?.status ?? "").toUpperCase();
    const authFail =
      emailAuth?.spf_header_result === "fail" ||
      emailAuth?.dkim_header_result === "fail" ||
      emailAuth?.dmarc_header_result === "fail";
    if (
      authFail ||
      hasHighOrCriticalFinding(senderFindings) ||
      rvStatus.includes("MISMATCH") ||
      rvStatus === "CONTRADICTED"
    ) {
      items.push({
        id: "sender",
        label: "Sender verification",
        value: "Warning",
        tone: "risk",
      });
    } else if (
      rvStatus === "VERIFIED" ||
      rvStatus === "AUTHORIZED" ||
      rvStatus === "CORROBORATED"
    ) {
      items.push({
        id: "sender",
        label: "Sender verification",
        value: "Verified",
        tone: "clean",
      });
    } else if (rvStatus === "UNABLE_TO_VERIFY" && !hasMediumFinding(senderFindings)) {
      items.push({
        id: "sender",
        label: "Sender verification",
        value: "Unable to verify",
        tone: "neutral",
      });
    } else if (rv || hasMediumFinding(senderFindings)) {
      items.push({
        id: "sender",
        label: "Sender verification",
        value: "Unverified",
        tone: "warn",
      });
    } else if (emailAuth && emailAuth.spf_header_result === "unavailable") {
      items.push({
        id: "sender",
        label: "Sender verification",
        value: "Not checked",
        tone: "neutral",
      });
    }
  }

  return items.slice(0, 6);
}

export function verdictDotClass(status: RiskStatus): string {
  switch (status) {
    case "KNOWN MALICIOUS":
      return "malicious";
    case "HIGH RISK / SUSPICIOUS":
      return "high";
    case "NEEDS VERIFICATION":
      return "verify";
    case "NO KNOWN THREAT DETECTED":
      return "clean";
    case "UNABLE TO VERIFY":
    default:
      return "unable";
  }
}
