import React, { useState } from "react";
import { ChevronDown, ChevronUp, Link2 } from "lucide-react";

export type LinkSourceChannel =
  | "whatsapp"
  | "sms"
  | "email"
  | "social_media"
  | "web"
  | "other";

interface LinkScanPanelProps {
  linkInput: string;
  linkSource: LinkSourceChannel;
  error?: string | null;
  isScanning: boolean;
  onLinkInputChange: (val: string) => void;
  onLinkSourceChange: (val: LinkSourceChannel) => void;
  onScanLink: () => void;
}

export function LinkScanPanel({
  linkInput,
  linkSource,
  error,
  isScanning,
  onLinkInputChange,
  onLinkSourceChange,
  onScanLink,
}: LinkScanPanelProps) {
  const [showSourceSelect, setShowSourceSelect] = useState(false);

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!linkInput.trim() || isScanning) return;
    onScanLink();
  };

  return (
    <form className="card" noValidate onSubmit={handleSubmit} aria-label="Scan a link">
      <div className="row-between" style={{ marginBottom: 8 }}>
        <label
          htmlFor="quick-link-input"
          className="field-label"
          style={{ marginBottom: 0 }}
        >
          <Link2 size={13} strokeWidth={1.9} aria-hidden="true" />
          <span>Scan a link</span>
        </label>

        <button
          type="button"
          className="btn-subtle-link"
          onClick={() => setShowSourceSelect((prev) => !prev)}
          aria-expanded={showSourceSelect}
        >
          <span>Source</span>
          {showSourceSelect ? (
            <ChevronUp size={12} strokeWidth={2} aria-hidden="true" />
          ) : (
            <ChevronDown size={12} strokeWidth={2} aria-hidden="true" />
          )}
        </button>
      </div>

      <div className="inline-link-row">
        <input
          id="quick-link-input"
          className="input"
          type="text"
          inputMode="url"
          value={linkInput}
          onChange={(e) => onLinkInputChange(e.target.value)}
          placeholder="Paste link (https://...)"
          disabled={isScanning}
          aria-label="Suspicious URL"
        />
        <button
          type="submit"
          className="btn-primary inline-link-btn"
          disabled={isScanning || !linkInput.trim()}
        >
          {isScanning ? "Scanning..." : "Scan Link"}
        </button>
      </div>

      {showSourceSelect && (
        <div style={{ marginTop: 8 }}>
          <select
            className="select"
            value={linkSource}
            onChange={(e) =>
              onLinkSourceChange(e.target.value as LinkSourceChannel)
            }
            disabled={isScanning}
            aria-label="Where you received the link"
          >
            <option value="whatsapp">Received on WhatsApp</option>
            <option value="sms">Received via SMS</option>
            <option value="email">Received via Email</option>
            <option value="social_media">Social media / chat</option>
            <option value="web">Website / other</option>
            <option value="other">Other</option>
          </select>
        </div>
      )}

      {error && (
        <div className="warning-inline" role="alert" style={{ marginTop: 6 }}>
          {error}
        </div>
      )}
    </form>
  );
}
