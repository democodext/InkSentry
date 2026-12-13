import {
  FileText,
  Inbox,
  Lock,
  LogOut,
  Mail,
  MailCheck,
  Shield,
} from "lucide-react";
import type { GmailMessageSummaryDTO, GmailStatusResponse } from "../../types/api";

interface CommSecurityPanelProps {
  gmailStatus: GmailStatusResponse | null;
  gmailMessages: GmailMessageSummaryDTO[];
  emailSender: string;
  emailReplyTo: string;
  emailSubject: string;
  emailBody: string;
  emailHeaders: string;
  isScanning: boolean;
  onConnectGmail: () => void;
  onLoadGmailMessages: () => void;
  onAnalyzeGmailMessage: (messageId: string) => void;
  onDisconnectGmail: () => void;
  onDocumentUpload: (file: File | undefined) => void;
  onEmailSenderChange: (value: string) => void;
  onEmailReplyToChange: (value: string) => void;
  onEmailSubjectChange: (value: string) => void;
  onEmailBodyChange: (value: string) => void;
  onEmailHeadersChange: (value: string) => void;
  onEmailSubmit: () => void;
}

export function CommSecurityPanel({
  gmailStatus,
  gmailMessages,
  emailSender,
  emailReplyTo,
  emailSubject,
  emailBody,
  emailHeaders,
  isScanning,
  onConnectGmail,
  onLoadGmailMessages,
  onAnalyzeGmailMessage,
  onDisconnectGmail,
  onDocumentUpload,
  onEmailSenderChange,
  onEmailReplyToChange,
  onEmailSubjectChange,
  onEmailBodyChange,
  onEmailHeadersChange,
  onEmailSubmit,
}: CommSecurityPanelProps) {
  return (
    <section
      className="stack-sm"
      data-testid="comm-security-panel"
      role="tabpanel"
      aria-label="Communication and Document Security"
    >
      <div className="card stack-sm">
        <div className="row-between">
          <span className="field-label" style={{ marginBottom: 0 }}>
            <Mail size={12} strokeWidth={1.75} aria-hidden="true" />
            <span>Gmail Read-Only Security</span>
          </span>
          <span className="perm-chip" data-testid="gmail-status-chip">
            <Lock size={10} strokeWidth={1.75} aria-hidden="true" />
            <span>
              {gmailStatus?.connected
                ? `Connected: ${gmailStatus.account_email ?? "mailbox"}`
                : gmailStatus?.oauth_setup_required
                  ? "OAuth Setup Needed"
                  : "Disconnected"}
            </span>
          </span>
        </div>

        <div className="helper-text">
          Requests read-only <code>gmail.readonly</code> for selected messages only. Tokens never
          leave the backend.
        </div>

        {gmailStatus?.connected ? (
          <div className="row-between">
            <button
              type="button"
              className="btn-primary"
              disabled={isScanning}
              onClick={onLoadGmailMessages}
            >
              <Inbox size={13} strokeWidth={1.75} aria-hidden="true" />
              <span>Load Recent Emails</span>
            </button>
            <button
              type="button"
              className="btn-secondary"
              disabled={isScanning}
              onClick={onDisconnectGmail}
            >
              <LogOut size={12} strokeWidth={1.75} aria-hidden="true" />
              <span>Disconnect</span>
            </button>
          </div>
        ) : (
          <button
            type="button"
            className="btn-secondary"
            disabled={isScanning || Boolean(gmailStatus?.oauth_setup_required)}
            onClick={onConnectGmail}
          >
            <MailCheck size={13} strokeWidth={1.75} aria-hidden="true" />
            <span>
              {gmailStatus?.oauth_setup_required
                ? "Configure Gmail OAuth on Backend"
                : "Connect Gmail (Read-Only)"}
            </span>
          </button>
        )}

        {gmailMessages.length > 0 && (
          <div className="stack-sm">
            {gmailMessages.map((msg) => (
              <div key={msg.message_id} className="finding-item">
                <div style={{ fontWeight: 600, fontSize: "12px" }}>{msg.subject}</div>
                <div className="helper-text">{msg.sender}</div>
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ marginTop: "6px" }}
                  disabled={isScanning}
                  onClick={() => onAnalyzeGmailMessage(msg.message_id)}
                >
                  <Shield size={12} strokeWidth={1.75} aria-hidden="true" />
                  <span>Analyze Email</span>
                </button>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="card stack-sm">
        <label className="field-label" htmlFor="doc-upload-input">
          <FileText size={12} strokeWidth={1.75} aria-hidden="true" />
          <span>Upload Document or Image (PDF, JPG, PNG, DOCX, TXT · Max 5 MB)</span>
        </label>
        <input
          id="doc-upload-input"
          type="file"
          accept=".pdf,.txt,.docx,.jpg,.jpeg,.png,application/pdf,text/plain,application/vnd.openxmlformats-officedocument.wordprocessingml.document,image/jpeg,image/png"
          className="input"
          disabled={isScanning}
          onChange={(e) => onDocumentUpload(e.target.files?.[0])}
        />
        <div className="helper-text">
          Processed in memory only; claims, OCR text, QR destinations, and embedded links are
          checked transparently without opening URLs.
        </div>
      </div>

      <div className="card stack-sm">
        <span className="field-label" style={{ marginBottom: 0 }}>
          <MailCheck size={12} strokeWidth={1.75} aria-hidden="true" />
          <span>Manual Email &amp; Header Analysis</span>
        </span>
        <input
          type="text"
          className="input"
          placeholder="From email (e.g. hr@company.com)"
          aria-label="From email address"
          value={emailSender}
          onChange={(e) => onEmailSenderChange(e.target.value)}
        />
        <input
          type="text"
          className="input"
          placeholder="Reply-To email (optional)"
          aria-label="Reply-To email address"
          value={emailReplyTo}
          onChange={(e) => onEmailReplyToChange(e.target.value)}
        />
        <input
          type="text"
          className="input"
          placeholder="Email subject"
          aria-label="Email subject"
          value={emailSubject}
          onChange={(e) => onEmailSubjectChange(e.target.value)}
        />
        <textarea
          className="textarea"
          placeholder="Paste email body (do not paste passwords or OTPs)"
          aria-label="Email body content"
          value={emailBody}
          onChange={(e) => onEmailBodyChange(e.target.value)}
        />
        <textarea
          className="textarea mono"
          style={{ minHeight: "54px" }}
          placeholder="Optional raw email headers (Authentication-Results, SPF/DKIM/DMARC)"
          aria-label="Raw email headers"
          value={emailHeaders}
          onChange={(e) => onEmailHeadersChange(e.target.value)}
        />
        <button
          type="button"
          className="btn-primary"
          disabled={isScanning}
          onClick={onEmailSubmit}
        >
          <Shield size={13} strokeWidth={1.75} aria-hidden="true" />
          <span>Analyze Email</span>
        </button>
      </div>
    </section>
  );
}
