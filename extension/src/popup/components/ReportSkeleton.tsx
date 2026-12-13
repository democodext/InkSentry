import { Loader2 } from "lucide-react";

interface ReportSkeletonProps {
  progressLabel: string;
}

export function ReportSkeleton({ progressLabel }: ReportSkeletonProps) {
  return (
    <div className="card stack-sm" data-testid="scan-progress" aria-live="polite">
      <div
        style={{
          display: "flex",
          alignItems: "center",
          gap: "8px",
          fontSize: "12px",
          color: "var(--brand-orange-text)",
          fontWeight: 500,
        }}
      >
        <Loader2 size={14} strokeWidth={1.85} className="spin" aria-hidden="true" />
        <span>{progressLabel || "Running security inspection..."}</span>
      </div>
      <div className="skeleton-line" style={{ width: "42%" }} />
      <div className="skeleton-line" style={{ width: "88%" }} />
      <div className="skeleton-line" style={{ width: "68%" }} />
    </div>
  );
}
