import { useMemo, useState } from "react";
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  CreditCard,
  Flag,
  Link2,
  ShieldAlert,
  UserCheck,
} from "lucide-react";
import type {
  RiskReportResponse,
  Severity,
  UserAssertionVerdict,
  UserReportAssertionDTO,
} from "../../types/api";
import type { LinkedUrlReportSummary } from "../../types/scan";
import {
  deduplicateFinancialClaimsForDisplay,
  formatContextLabel,
  formatFinancialRow,
  formatSourceAttribution,
  formatVerificationLabel,
  getFindingGuidance,
  sanitizeEntityDisplay,
} from "./evidence-helpers";
import { DocumentVerificationView } from "./DocumentVerificationView";
import { StatusBadge } from "./StatusBadge";
import { TechnicalDetailsSection } from "./TechnicalDetailsSection";
import { deriveScanCompletionSummary } from "./visual-helpers";

type FindingFilter = "all" | "high_crit" | "medium" | "low_info";

const IDENTITY_LABELS: Record<string, string> = {
  outer_sender: "Gmail Outer Sender",
  sender: "Sender",
  forwarded_author: "Forwarded Original Author",
  body_mentioned_author: "Body-Mentioned Author",
  message_author: "Message Author",
  recruiter: "Recruiter",
  claimed_organization: "Claimed Organization",
  verified_organization: "Verified Organization",
  recipient: "Recipient",
  account_owner: "Account Owner",
};

function severityMatchesFilter(severity: Severity, filter: FindingFilter): boolean {
  if (filter === "all") return true;
  if (filter === "high_crit") return severity === "critical" || severity === "high";
  if (filter === "medium") return severity === "medium";
  return severity === "low" || severity === "info";
}

function formatUrlStatusLabel(status: RiskReportResponse["status"]): string {
  switch (status) {
    case "KNOWN MALICIOUS":
      return "Known Malicious";
    case "HIGH RISK / SUSPICIOUS":
      return "High Risk";
    case "NEEDS VERIFICATION":
      return "Needs Verification";
    case "NO KNOWN THREAT DETECTED":
      return "No Known Threat";
    case "UNABLE TO VERIFY":
    default:
      return "Unable to Verify";
  }
}

interface EvidenceViewProps {
  report: RiskReportResponse;
  sourceTitle: string;
  sourceDomain: string;
  sampledLinkReports?: LinkedUrlReportSummary[];
  onBackToSummary: () => void;
  onSubmitFeedback?: (
    verdict: UserAssertionVerdict,
    note?: string,
  ) => Promise<UserReportAssertionDTO>;
}

export function EvidenceView({
  report,
  sourceTitle,
  sourceDomain,
  sampledLinkReports = [],
  onBackToSummary,
  onSubmitFeedback,
}: EvidenceViewProps) {
  const [findingFilter, setFindingFilter] = useState<FindingFilter>("all");
  const [expandedFindingIds, setExpandedFindingIds] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    if (report.findings[0]) {
      initial[report.findings[0].finding_id] = true;
    }
    return initial;
  });
  const [examplesOpen, setExamplesOpen] = useState(false);
  const [expandedFinancialIdx, setExpandedFinancialIdx] = useState<Record<number, boolean>>({});
  const [feedbackOpen, setFeedbackOpen] = useState(false);
  const [feedbackNote, setFeedbackNote] = useState("");
  const [feedbackBusy, setFeedbackBusy] = useState(false);
  const [feedbackError, setFeedbackError] = useState<string | null>(null);
  const [submittedAssertion, setSubmittedAssertion] = useState<UserReportAssertionDTO | null>(null);

  const financialEntries = useMemo(
    () => deduplicateFinancialClaimsForDisplay(report.claims.financial_claims ?? []),
    [report.claims.financial_claims],
  );
  const illustrativeClaims = report.claims.illustrative_financial_claims ?? [];
  const identityRecords = report.claims.identity_records ?? [];
  const completion = useMemo(() => deriveScanCompletionSummary(report), [report]);

  const filteredFindings = useMemo(
    () => report.findings.filter((f) => severityMatchesFilter(f.severity, findingFilter)),
    [report.findings, findingFilter],
  );

  function toggleFinding(id: string) {
    setExpandedFindingIds((prev) => ({ ...prev, [id]: !prev[id] }));
  }

  function toggleFinancialSource(idx: number) {
    setExpandedFinancialIdx((prev) => ({ ...prev, [idx]: !prev[idx] }));
  }

  async function handleAssertion(verdict: UserAssertionVerdict) {
    if (!onSubmitFeedback || feedbackBusy) return;
    setFeedbackBusy(true);
    setFeedbackError(null);
    try {
      const saved = await onSubmitFeedback(verdict, feedbackNote.trim() || undefined);
      setSubmittedAssertion(saved);
    } catch (err) {
      setFeedbackError(err instanceof Error ? err.message : "Could not record user assessment.");
    } finally {
      setFeedbackBusy(false);
    }
  }

  const sanitizedClaimedCompany = sanitizeEntityDisplay(
    report.company_verification?.claimed_company ??
      report.claims.claimed_company ??
      report.claims.claimed_organization,
  );

  const showIdentitySection = Boolean(
    identityRecords.length > 0 ||
      report.claims.sender_email ||
      sanitizedClaimedCompany ||
      report.company_verification ||
      report.recruiter_verification,
  );

  return (
    <section className="card stack-sm" style={{ gap: 12 }} data-testid="evidence-view">
      {/* Navigation header */}
      <div className="result-nav-bar">
        <button
          type="button"
          className="back-btn"
          data-testid="back-to-summary-btn"
          onClick={onBackToSummary}
        >
          <ArrowLeft size={13} strokeWidth={1.85} aria-hidden="true" />
          <span>Back to Summary</span>
        </button>
        <StatusBadge status={report.status} compact />
      </div>

      <div style={{ minWidth: 0 }}>
        <div className="verdict-source-title" title={sourceTitle}>
          {sourceTitle}
        </div>
        <div className="row-between" style={{ marginTop: 2 }}>
          <span className="verdict-source-domain" title={sourceDomain}>
            {sourceDomain} · {formatContextLabel(report.classification?.category ?? report.context_category)}
          </span>
          <span className={`completion-pill tone-${completion.tone}`}>
            {completion.label}
          </span>
        </div>
      </div>

      {/* 1. Why the content was flagged */}
      <div className="report-divider" data-testid="evidence-findings-section">
        <div className="section-title">
          <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
            <ShieldAlert size={13} strokeWidth={1.85} aria-hidden="true" />
            <span>
              {report.findings.length === 0
                ? "Why This Result (0 Flags)"
                : `Why It Was Flagged (${report.findings.length})`}
            </span>
          </span>
        </div>

        {report.findings.length > 3 && (
          <div className="filter-row" role="group" aria-label="Filter findings by severity">
            {(
              [
                ["all", `All (${report.findings.length})`],
                ["high_crit", "Critical/High"],
                ["medium", "Medium"],
                ["low_info", "Low/Info"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                className={`filter-pill ${findingFilter === key ? "active" : ""}`}
                onClick={() => setFindingFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
        )}

        {filteredFindings.length === 0 ? (
          <div className="helper-text">
            {report.findings.length === 0
              ? completion.status === "unable_to_verify"
                ? "Checks could not verify enough details to assess threat flags reliably."
                : "No suspicious findings were flagged within the completed checks."
              : "No findings match the selected severity filter."}
          </div>
        ) : (
          <div className="stack-sm">
            {filteredFindings.map((finding) => {
              const isItemOpen = Boolean(expandedFindingIds[finding.finding_id]);
              const guidance = getFindingGuidance(finding, report);
              const sourceLabel = formatSourceAttribution(finding.source_type, finding.source_reference);
              return (
                <div key={finding.finding_id} className="finding-card">
                  <button
                    type="button"
                    className="finding-card-trigger"
                    aria-expanded={isItemOpen}
                    onClick={() => toggleFinding(finding.finding_id)}
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ fontSize: "12.5px", fontWeight: 600 }}>{finding.title}</div>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, marginTop: 4, flexWrap: "wrap" }}>
                        <span className={`sev-chip sev-${finding.severity}`}>{finding.severity}</span>
                        <span className="helper-text">
                          {finding.evidence_strength} confidence · {sourceLabel}
                        </span>
                      </div>
                    </div>
                    <span style={{ color: "var(--text-secondary)", flexShrink: 0, marginTop: 2 }}>
                      {isItemOpen ? (
                        <ChevronDown size={14} strokeWidth={1.85} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={14} strokeWidth={1.85} aria-hidden="true" />
                      )}
                    </span>
                  </button>

                  {isItemOpen && (
                    <div className="finding-card-body">
                      <div style={{ fontSize: "12px", color: "var(--text-primary)" }}>
                        {finding.description}
                      </div>
                      <div className="helper-text">
                        <strong style={{ color: "var(--text-primary)" }}>Why it matters: </strong>
                        {guidance.whyItMatters}
                      </div>
                      {guidance.evidenceLines.length > 0 && (
                        <div className="evidence-kv">
                          {guidance.evidenceLines.map((line, i) => (
                            <div key={i}>{line}</div>
                          ))}
                        </div>
                      )}
                      {finding.recommended_action && (
                        <div className="helper-text" style={{ color: "var(--brand-orange-text)", fontWeight: 500 }}>
                          Next step: {finding.recommended_action}
                        </div>
                      )}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </div>

      {/* Document Deep Research Overview, Claims, Questions & Evidence */}
      {(report.document_analysis || report.document_verification) && (
        <DocumentVerificationView
          analysis={report.document_analysis}
          verification={report.document_verification}
        />
      )}

      {/* 2. Deduplicated Financial Claims & Source Disclosure */}
      {(financialEntries.length > 0 || illustrativeClaims.length > 0) && (
        <div className="report-divider" data-testid="financial-claims-card">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <CreditCard size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>Financial Claims ({financialEntries.length})</span>
            </span>
          </div>

          {financialEntries.length > 0 && (
            <div className="fin-list">
              {financialEntries.map((entry, idx) => {
                const fc = entry.claim;
                const row = formatFinancialRow(fc);
                const isOpen = Boolean(expandedFinancialIdx[idx]);
                return (
                  <div key={`${fc.claim_type}-${idx}`} className="fin-row">
                    <div className="fin-row-top">
                      <span className="fin-label">{row.label}</span>
                      <span className="fin-amount">{row.amountDisplay}</span>
                    </div>
                    <div className="fin-sub">
                      <span>{row.purposeLine}</span>
                      {row.refundBadge && <span className="perm-chip">{row.refundBadge}</span>}
                    </div>
                    <div style={{ marginTop: "5px" }}>
                      <button
                        type="button"
                        className="btn-subtle-link"
                        aria-expanded={isOpen}
                        onClick={() => toggleFinancialSource(idx)}
                      >
                        <span>{isOpen ? "Hide source" : "Show source"}</span>
                      </button>
                    </div>
                    {isOpen && (
                      <div className="fin-source-quote">
                        {entry.sourceSentences.map((sentence, sIdx) => (
                          <div key={sIdx}>Source: &ldquo;{sentence}&rdquo;</div>
                        ))}
                        {entry.sourceReferences.length > 0 && (
                          <div style={{ marginTop: "2px", color: "var(--text-muted)" }}>
                            Provenance: {entry.sourceReferences.join(", ")}
                          </div>
                        )}
                        {!row.refundBadge && (
                          <div style={{ marginTop: "2px", color: "var(--text-muted)" }}>
                            Refund terms: Not specified in this message
                          </div>
                        )}
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          )}

          {illustrativeClaims.length > 0 && (
            <div style={{ marginTop: "8px" }} data-testid="illustrative-claims-section">
              <button
                type="button"
                className="btn-subtle-link"
                aria-expanded={examplesOpen}
                onClick={() => setExamplesOpen((prev) => !prev)}
              >
                {examplesOpen ? (
                  <ChevronDown size={13} strokeWidth={1.85} aria-hidden="true" />
                ) : (
                  <ChevronRight size={13} strokeWidth={1.85} aria-hidden="true" />
                )}
                <span>
                  Illustrative examples ({illustrativeClaims.length} — not payment obligations)
                </span>
              </button>
              {examplesOpen && (
                <div className="fin-list" style={{ marginTop: "6px" }}>
                  {illustrativeClaims.map((ic, idx) => {
                    const row = formatFinancialRow(ic);
                    return (
                      <div key={`${ic.claim_type}-ex-${idx}`} className="fin-row" style={{ opacity: 0.88 }}>
                        <div className="fin-row-top">
                          <span className="fin-label">{row.label} (Example)</span>
                          <span className="fin-amount">{row.amountDisplay}</span>
                        </div>
                        <div className="helper-text" style={{ marginTop: "2px" }}>
                          &ldquo;{row.sourceSentence}&rdquo;
                        </div>
                      </div>
                    );
                  })}
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* 3. Sender & Organization Identity */}
      {showIdentitySection && (
        <div className="report-divider" data-testid="evidence-identity-section">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <UserCheck size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>Sender &amp; Organization Identity</span>
            </span>
          </div>

          <div className="stack-sm">
            {identityRecords.map((rec, idx) => {
              const safeDisplay = sanitizeEntityDisplay(rec.display_name, 120);
              const safeId = sanitizeEntityDisplay(rec.identifier, 160);
              return (
                <div key={`${rec.role}-${idx}`} className="finding-item">
                  <div className="row-between">
                    <strong style={{ fontSize: "12px" }}>{IDENTITY_LABELS[rec.role] ?? rec.role}</strong>
                    <span className="perm-chip">
                      {rec.confidence.charAt(0).toUpperCase() + rec.confidence.slice(1)} confidence
                    </span>
                  </div>
                  <div className="helper-text" style={{ marginTop: "3px" }}>
                    {rec.is_redacted
                      ? safeDisplay ?? "Redacted"
                      : safeDisplay && safeId
                        ? `${safeDisplay} <${safeId}>`
                        : safeId || safeDisplay || "Unknown"}
                  </div>
                </div>
              );
            })}

            {identityRecords.length === 0 && report.claims.sender_email && (
              <div className="finding-item">
                <div className="row-between">
                  <strong style={{ fontSize: "12px" }}>Sender Email</strong>
                  <span className="perm-chip">Observed</span>
                </div>
                <div className="helper-text" style={{ marginTop: "3px" }}>
                  {report.claims.sender_email}
                </div>
              </div>
            )}

            {report.company_verification && (
              <div className="finding-item">
                <div className="row-between">
                  <strong style={{ fontSize: "12px" }}>
                    {sanitizedClaimedCompany ?? "Claimed Organization"}
                  </strong>
                  <span className="perm-chip">
                    {formatVerificationLabel(report.company_verification.status)}
                  </span>
                </div>
                {report.company_verification.status === "PARTIALLY_CORROBORATED" && (
                  <div className="caution-inline" style={{ marginTop: "4px" }}>
                    Domain presence alone does not verify sender authorization or program legitimacy.
                  </div>
                )}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. URL Findings */}
      {(report.urls.length > 0 || sampledLinkReports.length > 0) && (
        <div className="report-divider" data-testid="evidence-urls-section">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <Link2 size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>URL Findings ({report.urls.length})</span>
            </span>
          </div>
          <div className="stack-sm">
            {report.urls.map((u, idx) => (
              <div key={`${u.raw_url}-${idx}`} className="finding-item">
                <div className="row-between">
                  <span className="mono" style={{ fontSize: "11.5px", wordBreak: "break-all" }}>
                    {u.final_domain || u.registrable_domain || u.normalized_url || u.raw_url}
                  </span>
                  <span className="perm-chip">{formatUrlStatusLabel(u.url_status)}</span>
                </div>
                <div className="helper-text" style={{ marginTop: "3px", wordBreak: "break-all" }}>
                  {u.normalized_url ?? u.raw_url}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. Collapsible Technical Verification Details */}
      <TechnicalDetailsSection report={report} sampledLinkReports={sampledLinkReports} />

      {/* 6. Discreet Secondary Feedback */}
      {onSubmitFeedback && (
        <div className="report-divider" data-testid="user-feedback-card">
          <div className="row-between">
            <span className="helper-text">Disagree with or want to flag this result?</span>
            <button
              type="button"
              className="btn-subtle-link"
              data-testid="feedback-toggle-btn"
              aria-expanded={feedbackOpen}
              onClick={() => setFeedbackOpen((prev) => !prev)}
            >
              <Flag size={11} strokeWidth={1.85} aria-hidden="true" />
              <span>{feedbackOpen ? "Hide feedback" : "Provide feedback"}</span>
            </button>
          </div>

          {feedbackOpen && (
            <div className="finding-item" style={{ marginTop: "8px" }}>
              <div className="helper-text" style={{ marginBottom: "6px" }}>
                Submitted feedback is saved as your personal assertion and kept separate from verified threat intelligence.
              </div>
              <input
                type="text"
                className="input-field"
                placeholder="Optional note (emails and phone numbers are scrubbed)"
                aria-label="User assessment note"
                maxLength={300}
                value={feedbackNote}
                onChange={(e) => setFeedbackNote(e.target.value)}
                style={{ marginBottom: "6px" }}
              />
              <div className="filter-row" role="group" aria-label="Submit user assessment" style={{ marginBottom: 0 }}>
                {(
                  [
                    ["looks_legitimate", "Looks Legitimate"],
                    ["suspicious", "Suspicious"],
                    ["confirmed_fraudulent", "Confirmed Fraudulent"],
                  ] as const
                ).map(([verdict, label]) => (
                  <button
                    key={verdict}
                    type="button"
                    disabled={feedbackBusy}
                    className={`filter-pill ${submittedAssertion?.verdict === verdict ? "active" : ""}`}
                    onClick={() => void handleAssertion(verdict)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              {feedbackError && (
                <div className="warning-inline" style={{ marginTop: "4px" }}>
                  {feedbackError}
                </div>
              )}
              {submittedAssertion && (
                <div
                  className="helper-text"
                  data-testid="user-feedback-saved"
                  style={{ marginTop: "6px", color: "var(--brand-orange-text)", fontWeight: 500 }}
                >
                  Saved your feedback: {submittedAssertion.verdict.replace(/_/g, " ")}.{" "}
                  {submittedAssertion.disclaimer}
                </div>
              )}
            </div>
          )}
        </div>
      )}
    </section>
  );
}
