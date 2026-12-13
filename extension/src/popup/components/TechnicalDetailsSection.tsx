import { useState } from "react";
import {
  AlertCircle,
  Building2,
  ChevronDown,
  ChevronRight,
  ClipboardList,
  ExternalLink,
  FileText,
  Link2,
  Mail,
  SlidersHorizontal,
  UserCheck,
} from "lucide-react";
import type { RiskReportResponse } from "../../types/api";
import type { LinkedUrlReportSummary } from "../../types/scan";
import {
  formatVerificationLabel,
  sanitizeCompensationDisplay,
  sanitizeEntityDisplay,
} from "./evidence-helpers";

const IDENTITY_ROLE_LABELS: Record<string, string> = {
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

function formatAuthResult(val?: string | null): string {
  if (!val) return "Unavailable";
  return val.charAt(0).toUpperCase() + val.slice(1).toLowerCase();
}

interface TechnicalDetailsSectionProps {
  report: RiskReportResponse;
  sampledLinkReports: LinkedUrlReportSummary[];
}

export function TechnicalDetailsSection({
  report,
  sampledLinkReports,
}: TechnicalDetailsSectionProps) {
  const [techOpen, setTechOpen] = useState(false);

  const {
    claims,
    company_verification,
    recruiter_verification,
    email_auth,
    document_analysis,
  } = report;

  const safeCompany = sanitizeEntityDisplay(
    claims.claimed_company || claims.claimed_organization,
  );
  const safeRole = sanitizeEntityDisplay(claims.role_title, 100);
  const safeCompensation = sanitizeCompensationDisplay(claims.stipend_or_salary);
  const safeWorkMode = sanitizeEntityDisplay(claims.work_mode, 40);
  const safeSender = sanitizeEntityDisplay(claims.sender_email, 200);

  const identityRecords = claims.identity_records ?? [];
  const hasOpportunityClaims = Boolean(
    safeCompany ||
      safeRole ||
      safeCompensation ||
      safeSender ||
      (claims.financial_requests && claims.financial_requests.length > 0) ||
      (claims.sensitive_info_requests && claims.sensitive_info_requests.length > 0),
  );

  return (
    <div className="report-divider">
      <button
        type="button"
        className="disclosure-btn"
        data-testid="technical-details-toggle"
        aria-expanded={techOpen}
        onClick={() => setTechOpen((prev) => !prev)}
      >
        <span style={{ display: "inline-flex", alignItems: "center", gap: "6px" }}>
          <SlidersHorizontal size={13} strokeWidth={1.85} aria-hidden="true" />
          <span>Technical verification details</span>
        </span>
        {techOpen ? (
          <ChevronDown size={15} strokeWidth={1.85} aria-hidden="true" />
        ) : (
          <ChevronRight size={15} strokeWidth={1.85} aria-hidden="true" />
        )}
      </button>

      {techOpen && (
        <div className="stack-sm" style={{ marginTop: "10px" }} data-testid="technical-details-panel">
          {document_analysis && (
            <div data-testid="document-analysis-card">
              <div className="section-heading" style={{ marginTop: 0 }}>
                <FileText size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Document Analysis</span>
              </div>
              <div className="finding-item">
                <div className="row-between">
                  <strong style={{ fontSize: "12px" }}>{document_analysis.filename}</strong>
                  <span className="perm-chip">
                    {document_analysis.document_type.toUpperCase()} · {document_analysis.extraction_coverage}
                  </span>
                </div>
                <div className="finding-meta">
                  <span>{document_analysis.file_size_bytes} bytes</span>
                  {document_analysis.page_count !== null && (
                    <span>{document_analysis.page_count} pages</span>
                  )}
                  <span>{document_analysis.extracted_chars} chars</span>
                  <span>{document_analysis.extracted_urls_count} URLs</span>
                </div>
                {document_analysis.warnings.length > 0 && (
                  <ul className="list-clean">
                    {document_analysis.warnings.map((w) => (
                      <li key={w}>{w}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {email_auth && (
            <div data-testid="email-auth-card">
              <div className="section-heading">
                <Mail size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Email Authentication &amp; Headers</span>
              </div>
              <div className="finding-item stack-sm" style={{ gap: 6 }}>
                <div className="tech-kv-grid">
                  <div className="tech-kv-item">
                    <div className="tech-kv-key">SPF check</div>
                    <div className="tech-kv-val">{formatAuthResult(email_auth.spf_header_result)}</div>
                  </div>
                  <div className="tech-kv-item">
                    <div className="tech-kv-key">DKIM check</div>
                    <div className="tech-kv-val">{formatAuthResult(email_auth.dkim_header_result)}</div>
                  </div>
                  <div className="tech-kv-item">
                    <div className="tech-kv-key">DMARC check</div>
                    <div className="tech-kv-val">{formatAuthResult(email_auth.dmarc_header_result)}</div>
                  </div>
                  {email_auth.dns_dmarc_policy && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">DNS DMARC policy</div>
                      <div className="tech-kv-val">{email_auth.dns_dmarc_policy}</div>
                    </div>
                  )}
                </div>
                {email_auth.from_reply_to_mismatch && (
                  <div className="warning-inline">
                    From ({email_auth.from_domain}) and Reply-To ({email_auth.reply_to_domain}) mismatch.
                  </div>
                )}
                {email_auth.attachments.length > 0 && (
                  <div className="helper-text">
                    Attachments: {email_auth.attachments.map((a) => a.filename).join(", ")}
                  </div>
                )}
                <div className="helper-text">
                  Passing SPF, DKIM, or DMARC does not prove an offer or sender is legitimate.
                </div>
              </div>
            </div>
          )}

          {company_verification && (
            <div data-testid="company-verification-card">
              <div className="section-heading">
                <Building2 size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Company Verification</span>
              </div>
              <div className="finding-item stack-sm" style={{ gap: 6 }}>
                <div className="row-between">
                  <strong style={{ fontSize: "12px" }}>
                    {sanitizeEntityDisplay(company_verification.claimed_company) ?? "Organization"}
                  </strong>
                  <span className="perm-chip">
                    {formatVerificationLabel(company_verification.status)}
                  </span>
                </div>
                {company_verification.official_website && (
                  <div className="mono helper-text">
                    {company_verification.official_website}
                  </div>
                )}
                {company_verification.status === "PARTIALLY_CORROBORATED" && (
                  <div className="caution-inline">
                    Partial domain or website presence never proves sender authorization, message authenticity, or program legitimacy.
                  </div>
                )}
                {company_verification.verification_breakdown && (
                  <div
                    className="tech-kv-grid"
                    data-testid="verification-breakdown-chips"
                  >
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Domain exists</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.domain_exists)}
                      </div>
                    </div>
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Organization corroborated</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.organization_identity_corroborated)}
                      </div>
                    </div>
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Sender domain auth</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.sender_domain_authenticated)}
                      </div>
                    </div>
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Sender authorization</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.message_sender_authorized)}
                      </div>
                    </div>
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Specific program</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.specific_program_verified)}
                      </div>
                    </div>
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Payment beneficiary</div>
                      <div className="tech-kv-val">
                        {formatVerificationLabel(company_verification.verification_breakdown.payment_beneficiary_verified)}
                      </div>
                    </div>
                  </div>
                )}
                {company_verification.verified_claims.length > 0 && (
                  <ul className="list-clean">
                    {company_verification.verified_claims.map((vc) => (
                      <li key={vc}>{vc}</li>
                    ))}
                  </ul>
                )}
                {company_verification.contradictions.length > 0 && (
                  <div className="warning-inline">
                    {company_verification.contradictions.join("; ")}
                  </div>
                )}
              </div>
            </div>
          )}

          {recruiter_verification && (
            <div data-testid="recruiter-verification-card">
              <div className="section-heading">
                <UserCheck size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Recruiter Verification</span>
              </div>
              <div className="finding-item">
                <div className="row-between">
                  <strong style={{ fontSize: "12px" }}>
                    {sanitizeEntityDisplay(recruiter_verification.recruiter_email, 160) ||
                      sanitizeEntityDisplay(recruiter_verification.recruiter_name, 100) ||
                      "Sender"}
                  </strong>
                  <span className="perm-chip">
                    {formatVerificationLabel(recruiter_verification.status)}
                  </span>
                </div>
                {recruiter_verification.reasons.length > 0 && (
                  <ul className="list-clean">
                    {recruiter_verification.reasons.map((reason) => (
                      <li key={reason}>{reason}</li>
                    ))}
                  </ul>
                )}
              </div>
            </div>
          )}

          {hasOpportunityClaims && (
            <div data-testid="opportunity-claims-card">
              <div className="section-heading">
                <ClipboardList size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Extracted Entities</span>
              </div>
              <div className="finding-item stack-sm" style={{ gap: 6 }}>
                <div className="tech-kv-grid">
                  {safeCompany && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Organization</div>
                      <div className="tech-kv-val">{safeCompany}</div>
                    </div>
                  )}
                  {safeRole && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Role</div>
                      <div className="tech-kv-val">{safeRole}</div>
                    </div>
                  )}
                  {safeCompensation && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Compensation</div>
                      <div className="tech-kv-val">{safeCompensation}</div>
                    </div>
                  )}
                  {safeWorkMode && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Work mode</div>
                      <div className="tech-kv-val">{safeWorkMode}</div>
                    </div>
                  )}
                  {safeSender && (
                    <div className="tech-kv-item">
                      <div className="tech-kv-key">Sender email</div>
                      <div className="tech-kv-val">{safeSender}</div>
                    </div>
                  )}
                </div>
                {claims.financial_requests && claims.financial_requests.length > 0 && (
                  <div className="warning-inline">
                    Financial requests: {claims.financial_requests.map((r) => r.replace(/_/g, " ")).join(", ")}
                  </div>
                )}
                {claims.sensitive_info_requests && claims.sensitive_info_requests.length > 0 && (
                  <div className="warning-inline">
                    Sensitive requests: {claims.sensitive_info_requests.map((r) => r.replace(/_/g, " ")).join(", ")}
                  </div>
                )}
              </div>
            </div>
          )}

          {identityRecords.length > 0 && (
            <div data-testid="identity-records-card">
              <div className="section-heading">
                <UserCheck size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Identity Provenance ({identityRecords.length})</span>
              </div>
              {identityRecords.map((idRec, idx) => (
                <div key={`${idRec.role}-${idx}`} className="finding-item">
                  <div className="row-between">
                    <strong style={{ fontSize: "11.5px" }}>
                      {IDENTITY_ROLE_LABELS[idRec.role] ?? idRec.role}
                    </strong>
                    <span className="perm-chip">{idRec.confidence}</span>
                  </div>
                  <div className="finding-meta">
                    <span>
                      {idRec.is_redacted
                        ? idRec.display_name ?? "Redacted"
                        : idRec.display_name && idRec.identifier
                          ? `${idRec.display_name} <${idRec.identifier}>`
                          : idRec.identifier || idRec.display_name || "Unknown"}
                    </span>
                    <span>provenance: {idRec.provenance.replace(/_/g, " ")}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          {report.urls.length > 0 && (
            <div>
              <div className="section-heading">
                <Link2 size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>DNS, RDAP &amp; Redirect Trace ({report.urls.length})</span>
              </div>
              {report.urls.map((u, idx) => (
                <div key={`${u.raw_url}-${idx}`} className="finding-item">
                  <div className="row-between">
                    <div className="mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                      {u.normalized_url ?? u.raw_url}
                    </div>
                    <span className="perm-chip">{u.url_status}</span>
                  </div>
                  <div className="finding-meta">
                    <span>Domain: {u.registrable_domain ?? "n/a"}</span>
                    <span>DNS: {u.dns_resolved ? "Resolved" : "Unresolved"}</span>
                    <span>Age: {u.domain_age_days !== null ? `${u.domain_age_days} days` : "Unknown"}</span>
                    <span>Hops: {u.redirect_chain.length}</span>
                  </div>
                  {u.redirect_chain.length > 1 && (
                    <div className="helper-text" style={{ marginTop: "4px" }}>
                      Final destination: <span className="mono">{u.final_url ?? u.final_domain}</span>
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}

          {sampledLinkReports.length > 0 && (
            <div>
              <div className="section-heading">
                <ExternalLink size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Sampled External Links ({sampledLinkReports.length})</span>
              </div>
              {sampledLinkReports.map((item) => (
                <div key={item.url} className="finding-item">
                  <div className="row-between">
                    <span className="mono" style={{ fontSize: "11px", wordBreak: "break-all" }}>
                      {item.url}
                    </span>
                    {item.report && <span className="perm-chip">{item.report.status}</span>}
                  </div>
                  {item.anchorText && <div className="helper-text">Text: {item.anchorText}</div>}
                  {item.errorMessage && <div className="warning-inline">{item.errorMessage}</div>}
                </div>
              ))}
            </div>
          )}

          {report.findings.length > 0 && (
            <div>
              <div className="section-heading">Technical Rule References</div>
              {report.findings.map((f) => (
                <div key={`${f.finding_id}-ref`} className="finding-item">
                  <div style={{ fontSize: "11.5px", fontWeight: 600 }}>{f.title}</div>
                  <div className="finding-meta">
                    <span>{f.signal_code}</span>
                    <span>method:{f.method}</span>
                    <span>cov:{f.coverage}</span>
                    <span>src:{f.source_type}</span>
                    <span>ref:{f.source_reference}</span>
                    <span>grp:{f.correlation_group}</span>
                  </div>
                </div>
              ))}
            </div>
          )}

          <div className="row-between" style={{ alignItems: "flex-start" }}>
            <div style={{ flex: 1 }}>
              <div className="section-heading" style={{ marginTop: 0 }}>
                Checks Performed
              </div>
              <ul className="list-clean">
                {report.checks_performed.length > 0 ? (
                  report.checks_performed.map((c) => <li key={c}>{c}</li>)
                ) : (
                  <li>None</li>
                )}
              </ul>
            </div>
            <div style={{ flex: 1 }}>
              <div className="section-heading" style={{ marginTop: 0 }}>
                Checks Not Performed
              </div>
              <ul className="list-clean">
                {report.checks_not_performed.length > 0 ? (
                  report.checks_not_performed.map((c) => <li key={c}>{c}</li>)
                ) : (
                  <li>None</li>
                )}
              </ul>
            </div>
          </div>

          {report.confidence_limitations.length > 0 && (
            <div>
              <div className="section-heading" style={{ marginTop: 0 }}>
                <AlertCircle size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Confidence Limitations</span>
              </div>
              <ul className="list-clean">
                {report.confidence_limitations.map((lim) => (
                  <li key={lim}>{lim}</li>
                ))}
              </ul>
            </div>
          )}

          <div className="finding-meta" style={{ borderTop: "1px solid var(--border-subtle)", paddingTop: "6px" }}>
            <span>Scan ID: {report.scan_id.slice(0, 8)}</span>
            <span>Checked: {new Date(report.checked_at).toLocaleString()}</span>
          </div>
        </div>
      )}
    </div>
  );
}
