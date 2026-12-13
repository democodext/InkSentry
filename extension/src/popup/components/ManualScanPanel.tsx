import { ClipboardCheck, Shield } from "lucide-react";

interface ManualScanPanelProps {
  manualInput: string;
  isScanning: boolean;
  onManualInputChange: (value: string) => void;
  onSubmit: () => void;
}

export function ManualScanPanel({
  manualInput,
  isScanning,
  onManualInputChange,
  onSubmit,
}: ManualScanPanelProps) {
  return (
    <section className="card stack-sm" role="tabpanel" aria-label="Manual Scan">
      <div>
        <label className="field-label" htmlFor="manual-scan-input">
          <ClipboardCheck size={12} strokeWidth={1.75} aria-hidden="true" />
          <span>Paste URL, WhatsApp/LinkedIn DM, or Job Description</span>
        </label>
        <textarea
          id="manual-scan-input"
          className="textarea"
          placeholder="Paste a suspicious link, WhatsApp/LinkedIn message, or internship post. Never paste passwords or OTPs."
          value={manualInput}
          onChange={(e) => onManualInputChange(e.target.value)}
        />
      </div>
      <button
        type="button"
        className="btn-primary"
        disabled={isScanning}
        onClick={onSubmit}
      >
        <Shield size={13} strokeWidth={1.75} aria-hidden="true" />
        <span>Analyze Submission</span>
      </button>
    </section>
  );
}
