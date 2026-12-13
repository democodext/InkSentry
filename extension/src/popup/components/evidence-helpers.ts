import type {
  ContextCategory,
  FinancialClaimDTO,
  FinancialClaimType,
  FindingDTO,
  RiskReportResponse,
  RiskStatus,
  SourceType,
} from "../../types/api";

export const FINANCIAL_LABEL_MAP: Record<FinancialClaimType, string> = {
  referral_reward: "Referral reward",
  program_fee: "Program fee",
  registration_fee: "Registration payment",
  training_fee: "Training fee",
  installment_schedule: "Remaining payment",
  application_fee: "Application fee",
  security_deposit: "Security deposit",
  task_activation_fee: "Task activation charge",
  withdrawal_fee: "Withdrawal or release fee",
  refundable_deposit: "Refundable deposit",
  non_refundable_deposit: "Non-refundable deposit",
  payment_deadline: "Payment deadline",
  commission: "Commission payout",
  internship_stipend: "Internship stipend",
  salary: "Salary / compensation",
};

export interface FormattedFinancialRow {
  label: string;
  amountDisplay: string;
  whoPaysWhom: string;
  purposeLine: string;
  refundBadge: "Refundable" | "Non-refundable" | null;
  sourceSentence: string;
}

export function formatFinancialRow(fc: FinancialClaimDTO): FormattedFinancialRow {
  const label = FINANCIAL_LABEL_MAP[fc.claim_type] ?? "Financial claim";
  const amountDisplay = fc.amount ?? "Amount not specified";

  let whoPaysWhom = "Payment party unspecified";
  if (fc.payment_direction === "outbound_from_user") {
    whoPaysWhom = fc.beneficiary ? `You pay ${fc.beneficiary}` : "You pay organizer";
  } else if (fc.payment_direction === "conditional_reward") {
    whoPaysWhom = "Organization pays you (conditional)";
  } else if (fc.payment_direction === "inbound_to_user") {
    whoPaysWhom = "Organization pays you";
  } else if (fc.payment_direction === "schedule_or_deadline") {
    whoPaysWhom = "Deferred payment schedule";
  }

  const purposeParts = [fc.condition || fc.payment_purpose, whoPaysWhom].filter(Boolean);
  const purposeLine = purposeParts.join(" · ");

  const refundBadge =
    fc.refundability === "refundable"
      ? "Refundable"
      : fc.refundability === "non_refundable"
        ? "Non-refundable"
        : null;

  return {
    label,
    amountDisplay,
    whoPaysWhom,
    purposeLine,
    refundBadge,
    sourceSentence: fc.source_sentence || fc.supporting_text,
  };
}

export function getMainExplanation(status: RiskStatus): string {
  switch (status) {
    case "KNOWN MALICIOUS":
      return "A known malicious indicator was identified. Do not open the link or provide information.";
    case "HIGH RISK / SUSPICIOUS":
      return "Multiple suspicious indicators were found. Avoid paying or sharing personal information until independently verified.";
    case "NEEDS VERIFICATION":
      return "We could not independently confirm the sender or organization. Verify before taking action.";
    case "NO KNOWN THREAT DETECTED":
      return "No known threats were identified in the completed checks. This does not guarantee safety.";
    case "UNABLE TO VERIFY":
      return "We could not complete enough checks to assess this content reliably.";
  }
}

export function formatContextLabel(category: ContextCategory): string {
  const labels: Record<ContextCategory, string> = {
    url: "URL Scan",
    website: "Web Page",
    email_inbox: "Webmail Inbox",
    transactional_email: "Transactional Notice",
    event_confirmation: "Event Confirmation",
    newsletter: "Newsletter",
    marketing_message: "Marketing Message",
    referral_program: "Referral Program",
    paid_training_program: "Paid Training",
    educational_promotion: "Educational Promotion",
    phishing_email: "Phishing Risk",
    job_opportunity: "Job Opportunity",
    internship_opportunity: "Internship Offer",
    recruitment_message: "Recruitment Message",
    email: "Email Message",
    general_text: "Text Submission",
    general_suspicious_content: "Suspicious Content",
    unknown: "Unclassified",
    unknown_content: "Unclassified",
  };
  return labels[category] ?? category;
}

export interface FindingGuidance {
  whyItMatters: string;
  evidenceLines: string[];
}

export function getFindingGuidance(finding: FindingDTO, report: RiskReportResponse): FindingGuidance {
  const code = finding.signal_code;
  const records = report.claims.identity_records ?? [];
  const breakdown = report.company_verification?.verification_breakdown;
  const evidenceLines: string[] = [];

  if (code === "EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM" || code === "MSG_SENDER_AUTHORIZATION_UNVERIFIED") {
    const outer = records.find((r) => r.role === "outer_sender" || r.role === "sender");
    const bodyAuthor = records.find(
      (r) => r.role === "forwarded_author" || r.role === "body_mentioned_author",
    );
    if (outer?.identifier) {
      evidenceLines.push(`Outer sender: ${outer.identifier}`);
    }
    if (bodyAuthor?.identifier) {
      const display = bodyAuthor.display_name
        ? `${bodyAuthor.display_name} (${bodyAuthor.identifier})`
        : bodyAuthor.identifier;
      evidenceLines.push(`Body-mentioned author: ${display}`);
    }
    if (breakdown) {
      evidenceLines.push(
        `Sender authorization: ${breakdown.message_sender_authorized === "verified" ? "Verified" : "Unverified"}`,
      );
    }
    return {
      whyItMatters:
        code === "EMAIL_PERSONAL_SENDER_CORPORATE_CLAIM"
          ? "The message came from a personal webmail account while referencing a corporate organization. This does not prove fraud, but it does not establish corporate authorization either."
          : "An existing domain or website does not prove that a specific email sender or promotion is officially authorized by that organization.",
      evidenceLines,
    };
  }

  if (code === "PROGRAM_FEE_DISCLOSURE" || code === "PROGRAM_FEE_HIGH_RISK_PRESSURE") {
    const fees = (report.claims.financial_claims ?? []).filter((fc) =>
      [
        "program_fee",
        "training_fee",
        "registration_fee",
        "application_fee",
        "security_deposit",
        "non_refundable_deposit",
        "installment_schedule",
      ].includes(fc.claim_type),
    );
    for (const fee of fees.slice(0, 3)) {
      const row = formatFinancialRow(fee);
      evidenceLines.push(`${row.label}: ${row.amountDisplay} — "${row.sourceSentence}"`);
    }
    if (breakdown?.payment_beneficiary_verified === "unverified") {
      evidenceLines.push("Payment beneficiary: Could not be independently verified");
    }
    return {
      whyItMatters:
        "Paid training or referral promotions can be legitimate, but requesting upfront fees without a verified corporate beneficiary or clear refund policy increases financial risk.",
      evidenceLines,
    };
  }

  if (code === "PRG_EXTERNAL_FORM_REGISTRATION" || code === "OPP_GENERIC_FORM_APPLICATION") {
    for (const u of report.urls.slice(0, 2)) {
      if (u.final_url || u.normalized_url) {
        evidenceLines.push(`Destination: ${u.final_url || u.normalized_url}`);
      }
    }
    return {
      whyItMatters:
        "Generic third-party forms can be created by anyone and do not prove corporate ownership or authorized fee collection.",
      evidenceLines,
    };
  }

  if (code === "OPP_REGISTRATION_OR_UPFRONT_FEE") {
    return {
      whyItMatters:
        "Legitimate employers rarely demand upfront registration fees, kit charges, or deposits to interview or receive an internship offer.",
      evidenceLines,
    };
  }

  if (code === "OPP_FREE_WEBMAIL_RECRUITER" || code === "OPP_RECRUITER_IDENTITY_CONTRADICTION") {
    if (report.claims.sender_email) {
      evidenceLines.push(`Sender address: ${report.claims.sender_email}`);
    }
    if (report.claims.claimed_company_domain) {
      evidenceLines.push(`Claimed organization domain: ${report.claims.claimed_company_domain}`);
    }
    return {
      whyItMatters:
        "Recruiters using personal webmail accounts or mismatched reply addresses cannot be verified against an official corporate directory.",
      evidenceLines,
    };
  }

  if (code === "OPP_CREDENTIAL_OR_OTP_REQUEST" || code === "EMAIL_PHISHING_ACCOUNT_LURE") {
    return {
      whyItMatters:
        "Requests for OTPs, passwords, or urgent account logins are strong indicators of credential theft or phishing attempts.",
      evidenceLines,
    };
  }

  return {
    whyItMatters:
      "This indicator highlights a gap or signal identified during automated checks that warrants caution before trusting the source.",
    evidenceLines,
  };
}

export function formatSourceAttribution(sourceType: SourceType, sourceReference?: string): string {
  switch (sourceType) {
    case "threat_intel":
      return "Threat intelligence check";
    case "dns_rdap":
      return "Domain & DNS analysis";
    case "redirect_tracer":
      return "Redirect destination analysis";
    case "email_auth":
      return "Email authentication & header check";
    case "ai_extractor":
      return "Structured content analysis";
    case "official_corroboration":
      return "Organization & domain verification";
    case "system_coverage":
      return "Verification coverage notice";
    case "deterministic_rule":
      return sourceReference && sourceReference.toLowerCase().includes("sender")
        ? "Sender identity verification"
        : "Pattern & policy verification";
    default:
      return "Automated verification check";
  }
}

function safeDomainFromUrl(rawUrl?: string | null): string | null {
  if (!rawUrl) return null;
  try {
    return new URL(rawUrl).host || null;
  } catch {
    return null;
  }
}

export function resolveSourceDisplay(
  report: RiskReportResponse,
  sourceTitle?: string,
  sourceUrl?: string,
): { title: string; domain: string } {
  const categoryLabel = formatContextLabel(report.classification?.category ?? report.context_category);
  const firstUrl = report.urls[0];
  const urlDomain =
    firstUrl?.final_domain ||
    firstUrl?.registrable_domain ||
    safeDomainFromUrl(firstUrl?.normalized_url || firstUrl?.raw_url) ||
    safeDomainFromUrl(sourceUrl);

  const cleanSourceTitle = sourceTitle?.trim();
  if (cleanSourceTitle && report.input_type === "page") {
    return {
      title: cleanSourceTitle,
      domain: safeDomainFromUrl(sourceUrl) || urlDomain || "Web page",
    };
  }

  const safeClaimedCompany = sanitizeEntityDisplay(report.claims.claimed_company);
  const safeClaimedOrg = sanitizeEntityDisplay(report.claims.claimed_organization);
  const safeRoleTitle = sanitizeEntityDisplay(report.claims.role_title, 100);
  const safeDocName = sanitizeEntityDisplay(report.document_analysis?.filename, 140);

  if (safeDocName) {
    return {
      title: safeDocName,
      domain: urlDomain ? `Document · ${urlDomain}` : "Submitted document",
    };
  }

  if (report.input_type === "url") {
    return {
      title:
        safeClaimedCompany ||
        safeClaimedOrg ||
        urlDomain ||
        categoryLabel,
      domain: urlDomain || firstUrl?.raw_url || "Submitted URL",
    };
  }

  if (report.input_type === "email") {
    const senderDomain = report.claims.sender_email?.includes("@")
      ? report.claims.sender_email.split("@")[1]
      : null;
    return {
      title:
        safeClaimedCompany ||
        safeClaimedOrg ||
        safeRoleTitle ||
        categoryLabel,
      domain: urlDomain || senderDomain || "Email message",
    };
  }

  return {
    title:
      sanitizeEntityDisplay(cleanSourceTitle, 140) ||
      safeClaimedCompany ||
      safeClaimedOrg ||
      safeRoleTitle ||
      categoryLabel,
    domain: urlDomain || "Submitted text",
  };
}



export function formatRelativeTime(isoTimestamp: string, nowMs: number = Date.now()): string {
  const parsed = Date.parse(isoTimestamp);
  if (Number.isNaN(parsed)) {
    return "Recently";
  }
  const diffSec = Math.max(0, Math.floor((nowMs - parsed) / 1000));
  if (diffSec < 45) return "Just now";
  const diffMin = Math.floor(diffSec / 60);
  if (diffMin < 60) return `${diffMin}m ago`;
  const diffHr = Math.floor(diffMin / 60);
  if (diffHr < 24) return `${diffHr}h ago`;
  const diffDay = Math.floor(diffHr / 24);
  if (diffDay < 7) return `${diffDay}d ago`;
  return new Date(parsed).toLocaleDateString(undefined, { month: "short", day: "numeric" });
}


export function sanitizeEntityDisplay(raw?: string | null, maxLen = 96): string | null {
  if (!raw) return null;
  const cleaned = raw.replace(/\s+/g, " ").trim().replace(/^[.,:\-|]+|[.,:\-|]+$/g, "");
  if (!cleaned || cleaned.length < 2 || cleaned.length > maxLen) return null;
  if (/[\r\n\t<>={}[\]]/.test(cleaned)) return null;
  if (/^[\d\W_]+$/.test(cleaned)) return null;
  if (/^(?:comp|org|role|domain|spf_dkim|sender_auth|payee|unavailable|unknown)\s*:/i.test(cleaned)) {
    return null;
  }
  if (/^(?:unavailable|unknown|none|null|n\/a|na)$/i.test(cleaned)) return null;
  return cleaned;
}

export function sanitizeCompensationDisplay(raw?: string | null): string | null {
  const cleaned = sanitizeEntityDisplay(raw, 64);
  if (!cleaned) return null;
  const numMatch = cleaned.match(/[\d,]+(?:\.\d+)?/);
  if (!numMatch) return null;
  const numericVal = Number(numMatch[0].replace(/,/g, ""));
  if (!Number.isFinite(numericVal)) return null;
  const hasCurrency = /(?:(?<![A-Za-z0-9_])(?:Rs\.?|INR|USD|EUR|LPA)|[₹$€£])/i.test(cleaned);
  if (!hasCurrency) return null;
  const hasRateUnit =
    /\b(?:lpa|k|lac|lakh|crore|hr|hour|day|week|month|mo|annum|year|yr)\b|\/(?:hr|hour|day|wk|week|mo|month|yr|year)/i.test(
      cleaned,
    );
  if (numericVal < 100 && !hasRateUnit) {
    return null;
  }
  return cleaned;
}

export function formatVerificationLabel(status?: string | null): string {
  const key = (status ?? "").trim().toUpperCase();
  switch (key) {
    case "VERIFIED":
      return "Verified";
    case "CORROBORATED":
      return "Corroborated";
    case "PARTIALLY_CORROBORATED":
      return "Partially matched";
    case "UNVERIFIED":
      return "Unverified";
    case "UNABLE_TO_VERIFY":
      return "Unable to verify";
    case "MISMATCH":
    case "CONTRADICTED":
    case "IMPERSONATION_RISK":
      return "Mismatch found";
    case "UNAVAILABLE":
      return "Unavailable";
    default:
      return "Unverified";
  }
}

export interface DeduplicatedFinancialEntry {
  claim: FinancialClaimDTO;
  sourceSentences: string[];
  sourceReferences: string[];
}

export function deduplicateFinancialClaimsForDisplay(
  claims: FinancialClaimDTO[],
): DeduplicatedFinancialEntry[] {
  const grouped = new Map<string, DeduplicatedFinancialEntry>();
  for (const fc of claims) {
    const key = [
      fc.claim_type,
      (fc.amount ?? "").trim().toLowerCase(),
      (fc.payment_purpose ?? "").trim().toLowerCase(),
      fc.payment_direction,
    ].join("|");
    const sentence = (fc.source_sentence || fc.supporting_text || "").trim();
    const ref = (fc.source_reference || "").trim();
    const existing = grouped.get(key);
    if (!existing) {
      grouped.set(key, {
        claim: fc,
        sourceSentences: sentence ? [sentence] : [],
        sourceReferences: ref ? [ref] : [],
      });
    } else {
      if (sentence && !existing.sourceSentences.includes(sentence)) {
        existing.sourceSentences.push(sentence);
      }
      if (ref && !existing.sourceReferences.includes(ref)) {
        existing.sourceReferences.push(ref);
      }
    }
  }
  return Array.from(grouped.values());
}
