import { Monitor, Moon, Settings, Shield, Sun, X } from "lucide-react";
import type { HealthResponse } from "../../types/api";
import type { ThemeMode } from "../../types/scan";

interface TopBarProps {
  health: HealthResponse | null;
  healthError: string | null;
  themeMode: ThemeMode;
  onCycleTheme: () => void;
  onOpenOptions: () => void;
  onClosePanel?: () => void;
  onRetryHealth?: () => void;
}

function ThemeIcon({ mode }: { mode: ThemeMode }) {
  if (mode === "light") return <Sun size={14} strokeWidth={1.85} aria-hidden="true" />;
  if (mode === "dark") return <Moon size={14} strokeWidth={1.85} aria-hidden="true" />;
  return <Monitor size={14} strokeWidth={1.85} aria-hidden="true" />;
}

export function TopBar({
  health,
  healthError,
  themeMode,
  onCycleTheme,
  onOpenOptions,
  onClosePanel,
  onRetryHealth,
}: TopBarProps) {
  const dotState = healthError ? "err" : health ? "ok" : "warn";
  const statusLabel = healthError ? "Offline" : health ? "Online" : "Checking";
  const pillTitle = healthError
    ? `Scanner service offline: ${healthError} (click to retry)`
    : "Scanner service status (click to refresh)";
  const themeLabel =
    themeMode === "system"
      ? "Theme: System (click to switch)"
      : themeMode === "light"
        ? "Theme: Light (click to switch)"
        : "Theme: Dark (click to switch)";

  return (
    <header className="topbar">
      <div className="brand">
        <div className="brand-mark" aria-hidden="true">
          <Shield size={14} strokeWidth={2.1} />
        </div>
        <span className="brand-title">inkSentry</span>
      </div>

      <div className="topbar-right">
        {onRetryHealth ? (
          <button
            type="button"
            className="conn-dot-btn"
            data-testid="backend-status-pill"
            onClick={onRetryHealth}
            title={pillTitle}
            aria-label={`Backend status: ${statusLabel}. Click to check connection.`}
          >
            <span className={`conn-dot ${dotState}`} aria-hidden="true" />
            <span>{statusLabel}</span>
          </button>
        ) : (
          <span
            className="conn-dot-btn"
            data-testid="backend-status-pill"
            title={healthError ? `Scanner service offline: ${healthError}` : "Scanner service status"}
          >
            <span className={`conn-dot ${dotState}`} aria-hidden="true" />
            <span>{statusLabel}</span>
          </span>
        )}

        <button
          type="button"
          className="icon-btn icon-btn-square"
          data-testid="theme-toggle-btn"
          onClick={onCycleTheme}
          title={themeLabel}
          aria-label={themeLabel}
        >
          <ThemeIcon mode={themeMode} />
        </button>

        <button
          type="button"
          className="icon-btn icon-btn-square"
          onClick={onOpenOptions}
          title="Settings & Help"
          aria-label="Open settings"
        >
          <Settings size={14} strokeWidth={1.85} aria-hidden="true" />
        </button>

        {onClosePanel && (
          <button
            type="button"
            className="icon-btn icon-btn-square"
            data-testid="close-panel-btn"
            onClick={onClosePanel}
            title="Close inkSentry panel"
            aria-label="Close inkSentry panel"
          >
            <X size={14} strokeWidth={1.9} aria-hidden="true" />
          </button>
        )}
      </div>
    </header>
  );
}
