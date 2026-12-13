import { useEffect, useState } from "react";
import {
  ArrowLeft,
  ChevronDown,
  ChevronRight,
  ChevronUp,
  FileSearch,
  ShieldAlert,
} from "lucide-react";
import type {
  RiskReportResponse,
  UserAssertionVerdict,
  UserReportAssertionDTO,
} from "../../types/api";
import type { LinkedUrlReportSummary } from "../../types/scan";
import { EvidenceView } from "./EvidenceView";
import { RiskBreakdownGrid } from "./RiskBreakdownGrid";
import { StatusBadge } from "./StatusBadge";
import {
  formatSourceAttribution,
  getFindingGuidance,
  resolveSourceDisplay,
} from "./evidence-helpers";
import {
  deriveScanCompletionSummary,
  formatPlainVerificationMethod,
  getConciseRecommendedAction,
  getConciseVerdictExplanation,
} from "./visual-helpers";

interface RiskReportPanelProps {
  report: RiskReportResponse;
  sampledLinkReports?: LinkedUrlReportSummary[];
  sourceTitle?: string;
  sourceUrl?: string;
  evidenceOpen: boolean;
  onToggleEvidence: (open: boolean) => void;
  onBackToScanner?: () => void;
  onInspectLinkedUrl?: (url: string) => void;
  onSubmitFeedback?: (
    verdict: UserAssertionVerdict,
    note?: string,
  ) => Promise<UserReportAssertionDTO>;
}

const DEFAULT_FINDINGS_LIMIT = 3;

export function RiskReportPanel({
  report,
  sampledLinkReports,
  sourceTitle,
  sourceUrl,
  evidenceOpen,
  onToggleEvidence,
  onBackToScanner,
  onSubmitFeedback,
}: RiskReportPanelProps) {
  const [expandedFindingIdx, setExpandedFindingIdx] = useState<number | null>(null);

  useEffect(() => {
    setExpandedFindingIdx(null);
  }, [report.scan_id]);

  const { title: resolvedTitle, domain: resolvedDomain } = resolveSourceDisplay(
    report,
    sourceTitle,
    sourceUrl,
  );

  if (evidenceOpen) {
    return (
      <EvidenceView
        report={report}
        sourceTitle={resolvedTitle}
        sourceDomain={resolvedDomain}
        sampledLinkReports={sampledLinkReports}
        onBackToSummary={() => onToggleEvidence(false)}
        onSubmitFeedback={onSubmitFeedback}
      />
    );
  }

  const topFindings = report.findings.slice(0, DEFAULT_FINDINGS_LIMIT);
  const extraFindingsCount = Math.max(0, report.findings.length - topFindings.length);
  const explanation = getConciseVerdictExplanation(report);
  const recommendedAction = getConciseRecommendedAction(report);
  const completion = deriveScanCompletionSummary(report);

  return (
    <div className="result-shell" data-testid="risk-report-panel">
      {onBackToScanner && (
        <div className="result-nav-bar">
          <button type="button" className="back-btn" onClick={onBackToScanner}>
            <ArrowLeft size={13} strokeWidth={1.9} aria-hidden="true" />
            <span>Back to Scanner</span>
          </button>
          <span className="recent-time">Security Result</span>
        </div>
      )}

      {/* A. VERDICT */}
      <section className="verdict-hero" aria-label="Verdict">
        <div className="verdict-source-row" data-testid="summary-source">
          <div className="verdict-source-title" title={resolvedTitle}>
            {resolvedTitle}
          </div>
          <div className="verdict-source-domain" title={resolvedDomain}>
            {resolvedDomain}
          </div>
        </div>

        <StatusBadge status={report.status} />

        <div className="main-explanation" data-testid="main-explanation">
          {explanation}
        </div>
      </section>

      {/* B. ANALYSIS OVERVIEW */}
      <section
        className="card"
        aria-label="Analysis overview"
        data-testid="analysis-overview-card"
      >
        <div className="overview-header">
          <span className="section-title" style={{ marginBottom: 0 }}>
            Analysis overview
          </span>
          <span
            className={`completion-pill tone-${completion.tone}`}
            data-testid="scan-completion-badge"
          >
            {completion.label}
          </span>
        </div>

        <RiskBreakdownGrid report={report} />

        {completion.caption && completion.status !== "completed" && (
          <div className="overview-footnote" data-testid="scan-completion-note">
            {completion.caption}
          </div>
        )}

        {(report.document_analysis || report.document_verification) && (
          <div className="overview-footnote" data-testid="doc-summary-line" style={{ marginTop: 6 }}>
            <strong>Document: </strong>
            {report.document_analysis?.filename ?? "Uploaded file"}
            {report.document_verification
              ? ` · Research: ${report.document_verification.verification_status} (${
                  report.document_verification.research_summary.live_research_enabled
                    ? `${report.document_verification.research_summary.queries_executed} queries`
                    : "Live research unconfigured"
                })`
              : ""}
          </div>
        )}
      </section>

      {/* C. RECOMMENDED ACTION */}
      <section
        className="action-callout"
        aria-label="Recommended action"
        data-testid="recommended-action"
      >
        <div className="action-callout-label">Recommended action</div>
        <div className="action-callout-text">{recommendedAction}</div>
      </section>

      {/* D. EVIDENCE */}
      {topFindings.length > 0 && (
        <section className="card" aria-label="Evidence findings" data-testid="top-findings-section">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <ShieldAlert size={13} strokeWidth={1.9} aria-hidden="true" />
              <span>Evidence</span>
            </span>
            {extraFindingsCount > 0 && (
              <span className="recent-time">+{extraFindingsCount} in full evidence</span>
            )}
          </div>

          <div className="stack-sm" style={{ gap: 7 }}>
            {topFindings.map((finding, idx) => {
              const isOpen = expandedFindingIdx === idx;
              const guidance = getFindingGuidance(finding, report);
              const shortDesc = finding.description || guidance.whyItMatters;

              return (
                <div
                  key={`${finding.signal_code}-${idx}`}
                  className="finding-card"
                  data-testid={`top-finding-card-${idx}`}
                >
                  <button
                    type="button"
                    className="finding-card-trigger"
                    aria-expanded={isOpen}
                    onClick={() =>
                      setExpandedFindingIdx((prev) => (prev === idx ? null : idx))
                    }
                  >
                    <div style={{ minWidth: 0, flex: 1 }}>
                      <div style={{ display: "flex", alignItems: "center", gap: 6, flexWrap: "wrap" }}>
                        <span
                          style={{
                            fontSize: 12.5,
                            fontWeight: 600,
                            color: "var(--text-primary)",
                          }}
                        >
                          {finding.title}
                        </span>
                        <span className={`sev-chip sev-${finding.severity}`}>
                          {finding.severity}
                        </span>
                      </div>
                      <div className="finding-one-line">{shortDesc}</div>
                    </div>
                    <span
                      style={{
                        color: "var(--text-secondary)",
                        flexShrink: 0,
                        marginTop: 2,
                      }}
                    >
                      {isOpen ? (
                        <ChevronUp size={15} strokeWidth={1.9} aria-hidden="true" />
                      ) : (
                        <ChevronDown size={15} strokeWidth={1.9} aria-hidden="true" />
                      )}
                    </span>
                  </button>

                  {isOpen && (
                    <div className="finding-card-body">
                      {guidance.evidenceLines.length > 0 && (
                        <div className="evidence-kv">
                          <strong style={{ color: "var(--text-primary)", fontSize: 11 }}>
                            Supporting text &amp; claim
                          </strong>
                          {guidance.evidenceLines.map((line, lineIdx) => (
                            <div key={lineIdx}>{line}</div>
                          ))}
                        </div>
                      )}

                      <div className="evidence-kv">
                        <div>
                          <strong style={{ color: "var(--text-primary)" }}>Method: </strong>
                          {formatPlainVerificationMethod(finding.method)}
                        </div>
                        <div>
                          <strong style={{ color: "var(--text-primary)" }}>Source: </strong>
                          {formatSourceAttribution(
                            finding.source_type,
                            finding.source_reference,
                          )}
                        </div>
                        <div>
                          <strong style={{ color: "var(--text-primary)" }}>Confidence: </strong>
                          {finding.evidence_strength}
                          {report.confidence_limitations.length > 0
                            ? ` · ${report.confidence_limitations[0]}`
                            : ""}
                        </div>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </section>
      )}

      <button
        type="button"
        className="btn-primary"
        data-testid="view-evidence-btn"
        onClick={() => onToggleEvidence(true)}
      >
        <FileSearch size={15} strokeWidth={1.9} aria-hidden="true" />
        <span>View Full Evidence</span>
        <ChevronRight size={15} strokeWidth={1.9} aria-hidden="true" />
      </button>
    </div>
  );
}
