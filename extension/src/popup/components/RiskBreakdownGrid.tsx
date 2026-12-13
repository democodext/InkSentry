import {
  Building2,
  CreditCard,
  FileSearch,
  Link2,
  ShieldCheck,
  UserCheck,
} from "lucide-react";
import type { RiskReportResponse } from "../../types/api";
import {
  buildRiskBreakdownItems,
  type BreakdownDimensionId,
} from "./visual-helpers";

interface RiskBreakdownGridProps {
  report: RiskReportResponse;
}

function DimensionIcon({ id }: { id: BreakdownDimensionId }) {
  switch (id) {
    case "links":
      return <Link2 size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "threat_intel":
      return <ShieldCheck size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "content":
      return <FileSearch size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "organization":
      return <Building2 size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "financial":
      return <CreditCard size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "sender":
    default:
      return <UserCheck size={13} strokeWidth={1.9} aria-hidden="true" />;
  }
}

export function RiskBreakdownGrid({ report }: RiskBreakdownGridProps) {
  const items = buildRiskBreakdownItems(report);
  if (items.length === 0) {
    return null;
  }

  return (
    <div
      className="breakdown-grid"
      data-testid="risk-breakdown-grid"
      aria-label="Analysis overview"
    >
      {items.map((item) => (
        <div key={item.id} className="breakdown-tile" data-dimension={item.id}>
          <span className={`breakdown-icon tone-${item.tone}`}>
            <DimensionIcon id={item.id} />
          </span>
          <div style={{ minWidth: 0 }}>
            <div className="breakdown-label">{item.label}</div>
            <div className="breakdown-value" title={item.value}>
              {item.value}
            </div>
          </div>
        </div>
      ))}
    </div>
  );
}
