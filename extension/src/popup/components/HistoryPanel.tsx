import { useMemo, useState } from "react";
import { ArrowLeft, ChevronRight, Clock, Trash2 } from "lucide-react";
import type { RiskStatus } from "../../types/api";
import type { ScanHistoryItem } from "../../types/scan";
import { formatRelativeTime } from "./evidence-helpers";
import { verdictDotClass } from "./visual-helpers";

type HistoryFilter = "all" | "risk" | "verify" | "clean";

interface HistoryPanelProps {
  items: ScanHistoryItem[];
  availableScanIds?: Set<string>;
  onClear: () => void;
  onBackToScanner?: () => void;
  onSelectItem?: (scanId: string) => void;
}

interface RecentHistoryStripProps {
  items: ScanHistoryItem[];
  availableScanIds?: Set<string>;
  onOpenHistory: () => void;
  onSelectItem?: (scanId: string) => void;
}

function verdictShortLabel(status: RiskStatus): string {
  switch (status) {
    case "KNOWN MALICIOUS":
      return "Malicious";
    case "HIGH RISK / SUSPICIOUS":
      return "High Risk";
    case "NEEDS VERIFICATION":
      return "Verify";
    case "NO KNOWN THREAT DETECTED":
      return "No Threat";
    case "UNABLE TO VERIFY":
    default:
      return "Unverified";
  }
}

function matchesHistoryFilter(item: ScanHistoryItem, filter: HistoryFilter): boolean {
  if (filter === "all") return true;
  if (filter === "risk") {
    return item.status === "KNOWN MALICIOUS" || item.status === "HIGH RISK / SUSPICIOUS";
  }
  if (filter === "verify") {
    return item.status === "NEEDS VERIFICATION" || item.status === "UNABLE TO VERIFY";
  }
  return item.status === "NO KNOWN THREAT DETECTED";
}

function itemDisplayLabel(item: ScanHistoryItem): string {
  const raw = item.inputLabel?.trim();
  if (!raw) return "Scanned item";
  if (raw.startsWith("http://") || raw.startsWith("https://")) {
    try {
      return new URL(raw).hostname.replace(/^www\./, "");
    } catch {
      return raw;
    }
  }
  return raw;
}

export function RecentHistoryStrip({
  items,
  availableScanIds,
  onOpenHistory,
  onSelectItem,
}: RecentHistoryStripProps) {
  if (items.length === 0) {
    return null;
  }

  const recent = items.slice(0, 3);

  return (
    <section className="card" aria-label="Recent scans" data-testid="recent-history-strip">
      <div className="section-title" style={{ marginBottom: 8 }}>
        <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
          <Clock size={13} strokeWidth={1.85} aria-hidden="true" />
          <span>Recent scans</span>
        </span>
        <button
          type="button"
          className="btn-subtle-link"
          data-testid="open-history-btn"
          onClick={onOpenHistory}
        >
          <span>View all ({items.length})</span>
          <ChevronRight size={12} strokeWidth={2} aria-hidden="true" />
        </button>
      </div>

      <div className="stack-sm" style={{ gap: 6 }}>
        {recent.map((item) => {
          const canOpen = Boolean(onSelectItem && availableScanIds?.has(item.scanId));
          return (
            <div key={item.scanId} className="recent-item">
              <div className="recent-left">
                <span
                  className={`verdict-dot ${verdictDotClass(item.status)}`}
                  title={verdictShortLabel(item.status)}
                  aria-label={verdictShortLabel(item.status)}
                />
                <span className="recent-label" title={item.inputLabel}>
                  {itemDisplayLabel(item)}
                </span>
              </div>

              <div style={{ display: "inline-flex", alignItems: "center", gap: 8, flexShrink: 0 }}>
                <span className="recent-time">{formatRelativeTime(item.checkedAt)}</span>
                {canOpen && (
                  <button
                    type="button"
                    className="btn-subtle-link"
                    onClick={() => onSelectItem?.(item.scanId)}
                  >
                    View
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>
    </section>
  );
}

export function HistoryPanel({
  items,
  availableScanIds,
  onClear,
  onBackToScanner,
  onSelectItem,
}: HistoryPanelProps) {
  const [filter, setFilter] = useState<HistoryFilter>("all");

  const filteredItems = useMemo(
    () => items.filter((item) => matchesHistoryFilter(item, filter)),
    [items, filter]
  );

  return (
    <div className="stack-sm" data-testid="history-panel">
      <div className="result-nav-bar">
        {onBackToScanner ? (
          <button type="button" className="back-btn" onClick={onBackToScanner}>
            <ArrowLeft size={13} strokeWidth={1.9} aria-hidden="true" />
            <span>Back to Scanner</span>
          </button>
        ) : (
          <span className="section-title" style={{ marginBottom: 0 }}>Scan History</span>
        )}

        {items.length > 0 && (
          <button type="button" className="btn-secondary" onClick={onClear}>
            <Trash2 size={12} strokeWidth={1.85} aria-hidden="true" />
            <span>Clear</span>
          </button>
        )}
      </div>

      <section className="card">
        <div className="section-title">
          <span>Scan History</span>
          <span className="recent-time">{items.length} saved</span>
        </div>

        {items.length > 0 && (
          <div className="filter-row" role="tablist" aria-label="Filter scan history">
            {(
              [
                ["all", "All"],
                ["risk", "Risk"],
                ["verify", "Verify"],
                ["clean", "Clean"],
              ] as const
            ).map(([key, label]) => (
              <button
                key={key}
                type="button"
                role="tab"
                aria-selected={filter === key}
                className={`filter-pill ${filter === key ? "active" : ""}`}
                onClick={() => setFilter(key)}
              >
                {label}
              </button>
            ))}
          </div>
        )}

        {items.length === 0 ? (
          <div className="empty-state">
            <span className="empty-state-title">No scan history yet</span>
            <span>Recent scan verdicts will appear here once you check a page or link.</span>
          </div>
        ) : filteredItems.length === 0 ? (
          <div className="empty-state">
            <span className="empty-state-title">No matching scans</span>
            <span>Try another verdict filter above.</span>
          </div>
        ) : (
          <div className="stack-sm" style={{ gap: 6 }}>
            {filteredItems.map((item) => {
              const canView = Boolean(onSelectItem && availableScanIds?.has(item.scanId));
              return (
                <div key={item.scanId} className="recent-item">
                  <div className="recent-left">
                    <span
                      className={`verdict-dot ${verdictDotClass(item.status)}`}
                      title={verdictShortLabel(item.status)}
                    />
                    <div style={{ minWidth: 0 }}>
                      <div className="recent-label" title={item.inputLabel}>
                        {itemDisplayLabel(item)}
                      </div>
                      <div className="recent-time">
                        {verdictShortLabel(item.status)} · {formatRelativeTime(item.checkedAt)}
                      </div>
                    </div>
                  </div>

                  {canView && (
                    <button
                      type="button"
                      className="btn-secondary"
                      style={{ padding: "4px 9px", fontSize: 11 }}
                      onClick={() => onSelectItem?.(item.scanId)}
                    >
                      View
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        )}
      </section>
    </div>
  );
}
