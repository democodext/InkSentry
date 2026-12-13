import type { RiskStatus } from "../types/api";
import {
  DEFAULT_EXTENSION_SETTINGS,
  type ExtensionSettings,
  type PendingContextAction,
  type ScanHistoryItem,
} from "../types/scan";
import { normalizeBackendUrl } from "../utils/validation";

const SETTINGS_KEY = "inksentry_settings";
const HISTORY_KEY = "inksentry_scan_history";
const PENDING_ACTION_KEY = "inksentry_pending_action";
const MAX_HISTORY_ITEMS = 20;
const VALID_STATUSES = new Set<RiskStatus>([
  "KNOWN MALICIOUS",
  "HIGH RISK / SUSPICIOUS",
  "NEEDS VERIFICATION",
  "NO KNOWN THREAT DETECTED",
  "UNABLE TO VERIFY",
]);

export async function loadSettings(): Promise<ExtensionSettings> {
  if (typeof chrome === "undefined" || !chrome.storage?.local) {
    return { ...DEFAULT_EXTENSION_SETTINGS };
  }
  try {
    const stored = await chrome.storage.local.get(SETTINGS_KEY);
    const raw = stored[SETTINGS_KEY];
    const obj =
      raw && typeof raw === "object" && !Array.isArray(raw)
        ? (raw as Partial<ExtensionSettings>)
        : {};

    let backendBaseUrl = DEFAULT_EXTENSION_SETTINGS.backendBaseUrl;
    if (typeof obj.backendBaseUrl === "string" && obj.backendBaseUrl.trim()) {
      try {
        backendBaseUrl = normalizeBackendUrl(obj.backendBaseUrl);
      } catch {
        backendBaseUrl = DEFAULT_EXTENSION_SETTINGS.backendBaseUrl;
      }
    }

    const timeoutRaw = Number(obj.requestTimeoutMs);
    const requestTimeoutMs =
      Number.isFinite(timeoutRaw) && timeoutRaw >= 3000 && timeoutRaw <= 60_000
        ? timeoutRaw
        : DEFAULT_EXTENSION_SETTINGS.requestTimeoutMs;

    const themeMode =
      obj.themeMode === "light" || obj.themeMode === "dark" || obj.themeMode === "system"
        ? obj.themeMode
        : DEFAULT_EXTENSION_SETTINGS.themeMode;

    return {
      backendBaseUrl,
      apiToken: typeof obj.apiToken === "string" ? obj.apiToken : "",
      requestTimeoutMs,
      themeMode,
      aiConsent: obj.aiConsent === true,
    };
  } catch {
    return { ...DEFAULT_EXTENSION_SETTINGS };
  }
}

export async function saveSettings(settings: ExtensionSettings): Promise<void> {
  if (typeof chrome === "undefined" || !chrome.storage?.local) return;
  await chrome.storage.local.set({ [SETTINGS_KEY]: settings });
}

function isValidScanHistoryItem(item: unknown): item is ScanHistoryItem {
  if (!item || typeof item !== "object" || Array.isArray(item)) return false;
  const r = item as Record<string, unknown>;
  return (
    typeof r.scanId === "string" &&
    r.scanId.length > 0 &&
    typeof r.inputLabel === "string" &&
    typeof r.status === "string" &&
    VALID_STATUSES.has(r.status as RiskStatus) &&
    typeof r.checkedAt === "string" &&
    !Number.isNaN(Date.parse(r.checkedAt)) &&
    (r.source === "page" || r.source === "link" || r.source === "manual")
  );
}

export async function loadScanHistory(): Promise<ScanHistoryItem[]> {
  if (typeof chrome === "undefined" || !chrome.storage?.local) return [];
  try {
    const stored = await chrome.storage.local.get(HISTORY_KEY);
    const items = stored[HISTORY_KEY];
    if (!Array.isArray(items)) return [];
    return items.filter(isValidScanHistoryItem).slice(0, MAX_HISTORY_ITEMS);
  } catch {
    return [];
  }
}

export async function appendScanHistory(item: ScanHistoryItem): Promise<ScanHistoryItem[]> {
  const existing = await loadScanHistory();
  const next = [item, ...existing.filter((x) => x.scanId !== item.scanId)].slice(0, MAX_HISTORY_ITEMS);
  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    await chrome.storage.local.set({ [HISTORY_KEY]: next });
  }
  return next;
}

export async function clearScanHistory(): Promise<void> {
  if (typeof chrome === "undefined" || !chrome.storage?.local) return;
  await chrome.storage.local.remove(HISTORY_KEY);
}

export async function setPendingContextAction(action: PendingContextAction): Promise<void> {
  if (typeof chrome === "undefined") return;
  const area = chrome.storage?.session ?? chrome.storage?.local;
  if (area) {
    await area.set({ [PENDING_ACTION_KEY]: action });
  }
}

export async function consumePendingContextAction(): Promise<PendingContextAction | null> {
  if (typeof chrome === "undefined") return null;
  const area = chrome.storage?.session ?? chrome.storage?.local;
  if (!area) return null;
  const stored = await area.get(PENDING_ACTION_KEY);
  const pending = stored[PENDING_ACTION_KEY] as PendingContextAction | undefined;
  if (!pending) return null;
  await area.remove(PENDING_ACTION_KEY);
  // Ignore stale pending actions older than 5 minutes.
  if (Date.now() - pending.createdAt > 5 * 60_000) {
    return null;
  }
  return pending;
}
