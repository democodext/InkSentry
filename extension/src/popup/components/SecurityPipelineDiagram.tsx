import {
  FileCheck2,
  FileText,
  Globe,
  Mail,
  Scale,
  ScanText,
  ShieldCheck,
} from "lucide-react";
import type { InputType, RiskReportResponse } from "../../types/api";
import {
  derivePipelineStages,
  type LiveScanStage,
  type PipelineStepItem,
} from "./visual-helpers";

interface SecurityPipelineDiagramProps {
  phase: LiveScanStage;
  report?: RiskReportResponse | null;
  sourceTypeHint?: InputType;
  title?: string;
}

function StepIcon({
  stepId,
  sourceType,
  isDocument,
}: {
  stepId: PipelineStepItem["id"];
  sourceType?: InputType | null;
  isDocument?: boolean;
}) {
  switch (stepId) {
    case "source":
      if (isDocument) {
        return <FileText size={13} strokeWidth={1.9} aria-hidden="true" />;
      }
      if (sourceType === "email") {
        return <Mail size={13} strokeWidth={1.9} aria-hidden="true" />;
      }
      return <Globe size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "content":
      return <ScanText size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "verification":
      return <ShieldCheck size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "risk":
      return <Scale size={13} strokeWidth={1.9} aria-hidden="true" />;
    case "result":
    default:
      return <FileCheck2 size={13} strokeWidth={1.9} aria-hidden="true" />;
  }
}

export function SecurityPipelineDiagram({
  phase,
  report = null,
  sourceTypeHint,
  title = "Security Analysis Pipeline",
}: SecurityPipelineDiagramProps) {
  const derived = derivePipelineStages(phase, report);
  const resolvedSourceType = report?.input_type ?? sourceTypeHint;
  const isDoc = Boolean(report?.document_analysis);

  return (
    <section
      className="pipeline-card"
      aria-label="Security analysis pipeline"
      data-testid="security-pipeline-diagram"
    >
      <div className="pipeline-header">
        <span className="pipeline-title">{title}</span>
        <span
          className={`pipeline-state-label ${derived.headerIdle ? "idle" : ""}`}
        >
          {derived.headerLabel}
        </span>
      </div>

      <ol
        className="pipeline-track"
        style={{ listStyle: "none", margin: 0, padding: 0 }}
      >
        {derived.steps.map((step) => (
          <li
            key={step.id}
            className={`pipeline-step ${step.state === "idle" ? "" : step.state}`.trim()}
            data-step-id={step.id}
            data-step-state={step.state}
          >
            <span className="pipeline-node">
              <StepIcon stepId={step.id} sourceType={resolvedSourceType} isDocument={isDoc} />
            </span>
            <div style={{ minWidth: 0 }}>
              <div className="pipeline-step-label">{step.label}</div>
              <div className="pipeline-step-sub">{step.sublabel}</div>
            </div>
          </li>
        ))}
      </ol>

      {derived.caption && (
        <div className="pipeline-caption">{derived.caption}</div>
      )}
    </section>
  );
}
