import {
  AlertTriangle,
  HelpCircle,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";
import type { RiskStatus } from "../../types/api";

interface StatusBadgeProps {
  status: RiskStatus;
  compact?: boolean;
}

const STATUS_CLASS_MAP: Record<RiskStatus, string> = {
  "KNOWN MALICIOUS": "status-malicious",
  "HIGH RISK / SUSPICIOUS": "status-high-risk",
  "NEEDS VERIFICATION": "status-verify",
  "NO KNOWN THREAT DETECTED": "status-no-threat",
  "UNABLE TO VERIFY": "status-unable",
};

function renderStatusIcon(status: RiskStatus, size: number) {
  switch (status) {
    case "KNOWN MALICIOUS":
      return <ShieldX size={size} strokeWidth={1.75} aria-hidden="true" />;
    case "HIGH RISK / SUSPICIOUS":
      return <ShieldAlert size={size} strokeWidth={1.75} aria-hidden="true" />;
    case "NEEDS VERIFICATION":
      return <AlertTriangle size={size} strokeWidth={1.75} aria-hidden="true" />;
    case "NO KNOWN THREAT DETECTED":
      return <ShieldCheck size={size} strokeWidth={1.75} aria-hidden="true" />;
    case "UNABLE TO VERIFY":
      return <HelpCircle size={size} strokeWidth={1.75} aria-hidden="true" />;
  }
}

export function StatusBadge({ status, compact = false }: StatusBadgeProps) {
  return (
    <span
      className={`status-pill ${STATUS_CLASS_MAP[status]} ${compact ? "compact" : ""}`}
      data-testid={compact ? undefined : "risk-status-badge"}
    >
      {renderStatusIcon(status, compact ? 12 : 14)}
      <span>{status}</span>
    </span>
  );
}
