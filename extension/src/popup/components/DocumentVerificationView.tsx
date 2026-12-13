import {
  CheckCircle2,
  ExternalLink,
  FileText,
  Globe,
  HelpCircle,
  SearchCheck,
  ShieldAlert,
} from "lucide-react";
import type {
  DocumentAnalysisDTO,
  DocumentVerificationDTO,
} from "../../types/api";
import { sanitizeHttpHref } from "../../utils/sanitization";

interface DocumentVerificationViewProps {
  analysis?: DocumentAnalysisDTO | null;
  verification?: DocumentVerificationDTO | null;
}

function formatUtcShort(iso: string | null | undefined): string {
  if (!iso) return "Unknown time";
  const dt = new Date(iso);
  if (Number.isNaN(dt.getTime())) return iso;
  return dt.toLocaleString(undefined, {
    month: "short",
    day: "numeric",
    hour: "2-digit",
    minute: "2-digit",
  });
}

function verificationTone(
  status: DocumentVerificationDTO["verification_status"] | string,
): "clean" | "warn" | "neutral" {
  if (status === "VERIFIED" || status === "verified") return "clean";
  if (status === "PARTIALLY VERIFIED" || status === "unresolved" || status === "manual_required") {
    return "warn";
  }
  return "neutral";
}

function ocrLabel(analysis: DocumentAnalysisDTO): string {
  const cov = analysis.ocr_coverage ?? "not_needed";
  if (cov === "not_needed") return "Not required (native text)";
  if (cov === "unavailable") return "Unavailable on server";
  if (cov === "failed") return "OCR failed / timed out";
  const conf =
    analysis.ocr_confidence !== undefined && analysis.ocr_confidence !== null
      ? ` · ${Math.round(analysis.ocr_confidence * 100)}% confidence`
      : "";
  return `${cov === "full" ? "Completed" : "Partial"}${conf}`;
}

export function DocumentVerificationView({
  analysis,
  verification,
}: DocumentVerificationViewProps) {
  if (!analysis && !verification) return null;

  const claims = verification?.extracted_claims;
  const org = claims?.organization;
  const issuer = claims?.issuer;
  const doc = claims?.document;
  const research = verification?.research_summary;

  return (
    <div className="stack-sm" data-testid="document-verification-section">
      {/* 1. Document Overview */}
      {analysis && (
        <div className="report-divider" data-testid="doc-overview-card">
          <div className="overview-header">
            <span className="section-title" style={{ marginBottom: 0 }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <FileText size={13} strokeWidth={1.85} aria-hidden="true" />
                <span>Document Overview</span>
              </span>
            </span>
            {verification && (
              <span
                className={`completion-pill tone-${verificationTone(verification.verification_status)}`}
                data-testid="doc-verification-pill"
              >
                {verification.verification_status}
              </span>
            )}
          </div>

          <div className="evidence-kv">
            <div>
              <strong style={{ color: "var(--text-primary)" }}>File: </strong>
              {analysis.filename} ({analysis.document_type.toUpperCase()} ·{" "}
              {Math.max(1, Math.round(analysis.file_size_bytes / 1024))} KB)
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Pages &amp; Extraction: </strong>
              {analysis.page_count !== null ? `${analysis.page_count} page(s) · ` : ""}
              {analysis.extraction_coverage} coverage ({analysis.extracted_chars} chars,{" "}
              {analysis.extracted_urls_count} URL(s))
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>OCR Status: </strong>
              {ocrLabel(analysis)}
            </div>
            {(analysis.qr_contents?.length ?? 0) > 0 && (
              <div>
                <strong style={{ color: "var(--text-primary)" }}>Decoded QR: </strong>
                {analysis.qr_contents?.join(", ")}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 2. Extracted Claims */}
      {claims && (
        <div className="report-divider" data-testid="doc-claims-card">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <SearchCheck size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>Extracted Document Claims</span>
            </span>
          </div>
          <div className="evidence-kv">
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Organization: </strong>
              {org?.legal_company_name || org?.claimed_company_name || "Not identified"}
              {org?.company_registration_number ? ` · Reg: ${org.company_registration_number}` : ""}
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Issuer: </strong>
              {issuer?.certificate_issuer || "Not identified"}
              {issuer?.issuer_designation ? ` (${issuer.issuer_designation})` : ""}
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Domain &amp; Accreditation: </strong>
              {org?.company_domain || issuer?.issuer_domain || "Not found"}
              {issuer?.accreditation_or_licensing_body
                ? ` · Claims ${issuer.accreditation_or_licensing_body}`
                : ""}
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Certificate / Ref ID: </strong>
              {doc?.certificate_or_reference_id || "None extracted"}
            </div>
            {(doc?.issue_date || doc?.expiry_date) && (
              <div>
                <strong style={{ color: "var(--text-primary)" }}>Dates: </strong>
                {doc.issue_date ? `Issued ${doc.issue_date}` : ""}
                {doc.issue_date && doc.expiry_date ? " · " : ""}
                {doc.expiry_date ? `Valid until ${doc.expiry_date}` : ""}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 3. Live Research Coverage */}
      {research && (
        <div className="report-divider" data-testid="doc-live-research-card">
          <div className="overview-header">
            <span className="section-title" style={{ marginBottom: 0 }}>
              <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
                <Globe size={13} strokeWidth={1.85} aria-hidden="true" />
                <span>Live Research Coverage</span>
              </span>
            </span>
            <span
              className={`completion-pill tone-${
                research.live_research_status === "completed"
                  ? "clean"
                  : research.live_research_status === "partial"
                    ? "warn"
                    : "neutral"
              }`}
              data-testid="live-research-status-pill"
            >
              {research.live_research_enabled
                ? `${research.queries_executed}/${research.queries_budget} queries`
                : "Not configured"}
            </span>
          </div>
          <div className="evidence-kv">
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Status: </strong>
              {research.status_reason} ({research.provider})
            </div>
            <div>
              <strong style={{ color: "var(--text-primary)" }}>Sources Checked: </strong>
              Official primary: {research.official_sources_checked} · Independent/company:{" "}
              {research.independent_sources_checked}
            </div>
            {verification && (
              <div>
                <strong style={{ color: "var(--text-primary)" }}>Domain / Issuer / Cert: </strong>
                Org {verification.company_verification} · Issuer {verification.issuer_verification} ·
                Cert {verification.certificate_verification}
              </div>
            )}
          </div>
        </div>
      )}

      {/* 4. Verification Findings (7 Questions + Grouped Outcomes) */}
      {verification && verification.verification_questions.length > 0 && (
        <div className="report-divider" data-testid="doc-questions-card">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <CheckCircle2 size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>Verification Matrix</span>
            </span>
          </div>
          <div className="stack-sm">
            {verification.verification_questions.map((vq) => (
              <div key={vq.dimension} className="finding-card" style={{ padding: "8px 10px" }}>
                <div className="row-between" style={{ gap: 6 }}>
                  <span style={{ fontSize: "12px", fontWeight: 600, color: "var(--text-primary)" }}>
                    {vq.question}
                  </span>
                  <span className={`completion-pill tone-${verificationTone(vq.status)}`}>
                    {vq.status.replace("_", " ")}
                  </span>
                </div>
                <div className="helper-text" style={{ marginTop: "3px" }}>
                  {vq.summary}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* 5. Source-Linked Evidence Ledger */}
      {verification && verification.evidence.length > 0 && (
        <div className="report-divider" data-testid="doc-evidence-ledger-card">
          <div className="section-title">
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <ShieldAlert size={13} strokeWidth={1.85} aria-hidden="true" />
              <span>Source-Linked Evidence ({verification.evidence.length})</span>
            </span>
          </div>
          <div className="stack-sm">
            {verification.evidence.map((ev) => {
              const safeHref = ev.source_url ? sanitizeHttpHref(ev.source_url) : null;
              return (
                <div key={ev.evidence_id} className="finding-card" style={{ padding: "8px 10px" }}>
                  <div className="row-between" style={{ gap: 6 }}>
                    <span style={{ fontSize: "12px", fontWeight: 600, color: "var(--text-primary)" }}>
                      {ev.source_name}
                    </span>
                    <span
                      className={`completion-pill tone-${
                        ev.relationship === "supports"
                          ? "clean"
                          : ev.relationship === "contradicts"
                            ? "warn"
                            : "neutral"
                      }`}
                    >
                      {ev.relationship}
                    </span>
                  </div>
                  <div style={{ fontSize: "11.5px", color: "var(--text-primary)", marginTop: "4px" }}>
                    {ev.extracted_fact}
                  </div>
                  <div className="helper-text" style={{ marginTop: "4px" }}>
                    Authority: {ev.authority_level.replace(/_/g, " ")} · Confidence: {ev.confidence} ·{" "}
                    Retrieved {formatUtcShort(ev.retrieved_at)}
                  </div>
                  {safeHref && (
                    <div style={{ marginTop: "4px" }}>
                      <a
                        href={safeHref}
                        target="_blank"
                        rel="noopener noreferrer"
                        className="btn-subtle-link"
                        style={{ display: "inline-flex", alignItems: "center", gap: 4 }}
                      >
                        <span className="truncate" style={{ maxWidth: 260 }}>
                          {ev.source_url}
                        </span>
                        <ExternalLink size={11} strokeWidth={1.85} aria-hidden="true" />
                      </a>
                    </div>
                  )}
                  {ev.limitations.length > 0 && (
                    <div className="helper-text" style={{ marginTop: "3px" }}>
                      <HelpCircle size={11} strokeWidth={1.75} style={{ display: "inline", marginRight: 4 }} />
                      {ev.limitations[0]}
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
}
