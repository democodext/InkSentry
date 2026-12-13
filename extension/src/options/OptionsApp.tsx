import React, { useEffect, useState } from "react";
import {
  CheckCircle2,
  HelpCircle,
  Lock,
  Monitor,
  Moon,
  RefreshCw,
  RotateCcw,
  Save,
  Shield,
  Sun,
} from "lucide-react";
import { InkSentryApiClient } from "../services/api-client";
import { loadSettings, saveSettings } from "../services/storage-service";
import {
  DEFAULT_EXTENSION_SETTINGS,
  type ExtensionSettings,
  type ThemeMode,
} from "../types/scan";
import { applyThemeToDocument } from "../utils/theme";
import { normalizeBackendUrl } from "../utils/validation";

export function OptionsApp() {
  const [settings, setSettings] = useState<ExtensionSettings>(
    DEFAULT_EXTENSION_SETTINGS
  );
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [errorMessage, setErrorMessage] = useState<string | null>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    void loadSettings().then((loaded) => {
      setSettings(loaded);
      applyThemeToDocument(loaded.themeMode);
    });
  }, []);

  const handleThemeChange = (mode: ThemeMode) => {
    setSettings((prev) => ({ ...prev, themeMode: mode }));
    applyThemeToDocument(mode);
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    setStatusMessage(null);
    setErrorMessage(null);

    try {
      const normalizedUrl = normalizeBackendUrl(settings.backendBaseUrl);
      const timeoutMs = Number(settings.requestTimeoutMs);
      if (!Number.isFinite(timeoutMs) || timeoutMs < 3000 || timeoutMs > 60_000) {
        throw new Error("Request timeout must be between 3000 ms and 60000 ms.");
      }

      const next: ExtensionSettings = {
        backendBaseUrl: normalizedUrl,
        apiToken: settings.apiToken.trim(),
        requestTimeoutMs: Math.round(timeoutMs),
        themeMode: settings.themeMode,
        aiConsent: settings.aiConsent,
      };
      await saveSettings(next);
      setSettings(next);
      applyThemeToDocument(next.themeMode);
      setStatusMessage("Settings saved.");
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Unable to save settings."
      );
    }
  };

  const handleTestConnection = async () => {
    setTesting(true);
    setStatusMessage(null);
    setErrorMessage(null);

    try {
      const normalizedUrl = normalizeBackendUrl(settings.backendBaseUrl);
      const client = new InkSentryApiClient({
        backendBaseUrl: normalizedUrl,
        apiToken: settings.apiToken.trim(),
        requestTimeoutMs: settings.requestTimeoutMs,
      });
      const health = await client.checkHealth();
      setStatusMessage(`Connected successfully (version ${health.version}).`);
    } catch (err) {
      setErrorMessage(
        err instanceof Error ? err.message : "Could not connect to backend."
      );
    } finally {
      setTesting(false);
    }
  };

  const handleReset = async () => {
    setSettings(DEFAULT_EXTENSION_SETTINGS);
    applyThemeToDocument(DEFAULT_EXTENSION_SETTINGS.themeMode);
    await saveSettings(DEFAULT_EXTENSION_SETTINGS);
    setErrorMessage(null);
    setStatusMessage("Reset to default settings.");
  };

  return (
    <main className="options-shell">
      <div className="row-between" style={{ marginBottom: 16 }}>
        <div className="brand">
          <div className="brand-mark" aria-hidden="true">
            <Shield size={14} strokeWidth={2.1} />
          </div>
          <div>
            <div className="brand-title">inkSentry Settings</div>
            <div className="brand-subtitle">
              Appearance, connection, privacy &amp; help
            </div>
          </div>
        </div>
      </div>

      <form className="stack-sm" style={{ gap: 14 }} onSubmit={handleSave}>
        <section className="card">
          <div className="section-title" style={{ marginBottom: 8 }}>
            <span>Appearance</span>
          </div>
          <div className="mode-pills" role="radiogroup" aria-label="Theme mode">
            {(
              [
                ["system", "System", Monitor],
                ["light", "Light", Sun],
                ["dark", "Dark", Moon],
              ] as const
            ).map(([mode, label, Icon]) => {
              const active = settings.themeMode === mode;
              return (
                <button
                  key={mode}
                  type="button"
                  role="radio"
                  aria-checked={active}
                  className={`mode-pill-btn ${active ? "active" : ""}`}
                  onClick={() => handleThemeChange(mode)}
                >
                  <Icon size={13} strokeWidth={1.9} aria-hidden="true" />
                  <span>{label}</span>
                </button>
              );
            })}
          </div>
        </section>

        <section className="card stack-sm" style={{ gap: 10 }}>
          <div className="section-title" style={{ marginBottom: 2 }}>
            <span>Scanner Service Connection</span>
          </div>

          <div>
            <label htmlFor="backend-url-input" className="field-label">
              Service URL
            </label>
            <input
              id="backend-url-input"
              className="input"
              type="url"
              value={settings.backendBaseUrl}
              onChange={(e) =>
                setSettings((prev) => ({
                  ...prev,
                  backendBaseUrl: e.target.value,
                }))
              }
              placeholder="http://127.0.0.1:8000"
            />
          </div>

          <div>
            <label htmlFor="api-token-input" className="field-label">
              Access Token (optional)
            </label>
            <input
              id="api-token-input"
              className="input"
              type="password"
              value={settings.apiToken}
              onChange={(e) =>
                setSettings((prev) => ({ ...prev, apiToken: e.target.value }))
              }
              placeholder="Paste bearer token if configured"
            />
          </div>

          <div>
            <label htmlFor="timeout-input" className="field-label">
              Request Timeout (ms)
            </label>
            <input
              id="timeout-input"
              className="input tabular-nums"
              type="number"
              min={3000}
              max={60000}
              step={500}
              value={settings.requestTimeoutMs}
              onChange={(e) =>
                setSettings((prev) => ({
                  ...prev,
                  requestTimeoutMs: Number(e.target.value),
                }))
              }
            />
          </div>

          <div className="options-actions">
            <button type="submit" className="btn-primary btn-primary-auto">
              <Save size={13} strokeWidth={1.9} aria-hidden="true" />
              <span>Save Settings</span>
            </button>

            <button
              type="button"
              className="btn-secondary"
              disabled={testing}
              onClick={() => void handleTestConnection()}
            >
              <RefreshCw
                size={13}
                strokeWidth={1.9}
                className={testing ? "spin" : ""}
                aria-hidden="true"
              />
              <span>{testing ? "Testing..." : "Test Connection"}</span>
            </button>

            <button
              type="button"
              className="btn-secondary"
              onClick={() => void handleReset()}
            >
              <RotateCcw size={13} strokeWidth={1.9} aria-hidden="true" />
              <span>Reset Defaults</span>
            </button>
          </div>
        </section>

        {statusMessage && (
          <div className="notice-box" role="status">
            <CheckCircle2 size={15} strokeWidth={1.9} aria-hidden="true" style={{ flexShrink: 0, marginTop: 1 }} />
            <span>{statusMessage}</span>
          </div>
        )}

        {errorMessage && (
          <div className="alert-box" role="alert">
            <span>{errorMessage}</span>
          </div>
        )}

        {/* Help & Documentation Section */}
        <section className="card stack-sm" aria-label="Help and privacy" style={{ gap: 8 }}>
          <div className="section-title" style={{ marginBottom: 0 }}>
            <span style={{ display: "inline-flex", alignItems: "center", gap: 6 }}>
              <HelpCircle size={13} strokeWidth={1.9} aria-hidden="true" />
              <span>How inkSentry Works &amp; Privacy</span>
            </span>
          </div>
          <p className="helper-text" style={{ margin: 0 }}>
            inkSentry analyzes visible page content, links, email headers, and recruitment claims
            only when you trigger a scan. It never silently reads your mailbox or transfers
            one tab&apos;s report onto another tab.
          </p>
          <div className="evidence-kv">
            <div style={{ display: "flex", alignItems: "center", gap: 6, color: "var(--text-primary)", fontWeight: 600 }}>
              <Lock size={12} strokeWidth={1.9} aria-hidden="true" />
              <span>Security &amp; Permissions</span>
            </div>
            <div>• Active-tab permission is requested only for the site you choose to scan.</div>
            <div>• Scan history stores compact verdict summaries locally; raw email bodies are not stored.</div>
            <div>• Your feedback flags are saved separately from verified threat intelligence.</div>
          </div>
        </section>
      </form>
    </main>
  );
}
