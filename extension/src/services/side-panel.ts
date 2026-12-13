import type { ScanOutcome } from "../types/scan";

export interface SidePanelCloseResult {
  closed: boolean;
  method: "sidePanel.close" | "unsupported";
  guidance?: string;
}

interface ChromeSidePanelExtended {
  close?: (options: { windowId?: number; tabId?: number }) => Promise<void>;
  setPanelBehavior?: (options: { openPanelOnActionClick?: boolean }) => Promise<void>;
}

/**
 * Closes the native Chrome Side Panel via chrome.sidePanel.close({ windowId }) (Chrome 141+).
 * Never pretends a React-only hide closed the browser panel, and never clears settings/history.
 */
export async function closeInkSentrySidePanel(
  preferredWindowId?: number | null,
): Promise<SidePanelCloseResult> {
  if (typeof chrome === "undefined") {
    return {
      closed: false,
      method: "unsupported",
      guidance: "Chrome side panel API is unavailable outside the browser extension environment.",
    };
  }

  const sidePanelApi = (chrome as unknown as { sidePanel?: ChromeSidePanelExtended }).sidePanel;
  if (!sidePanelApi || typeof sidePanelApi.close !== "function") {
    return {
      closed: false,
      method: "unsupported",
      guidance:
        "Direct close requires Chrome 141+. Click Chrome's native × close button in the top-right Side Panel bar.",
    };
  }

  let targetWindowId = preferredWindowId ?? undefined;
  if (targetWindowId === undefined && chrome.windows?.getCurrent) {
    try {
      const currentWindow = await chrome.windows.getCurrent();
      targetWindowId = currentWindow?.id;
    } catch {
      targetWindowId = undefined;
    }
  }

  try {
    await sidePanelApi.close(targetWindowId !== undefined ? { windowId: targetWindowId } : {});
    return { closed: true, method: "sidePanel.close" };
  } catch {
    return {
      closed: false,
      method: "unsupported",
      guidance:
        "Could not close programmatically. Click Chrome's native × close button in the Side Panel bar.",
    };
  }
}

export interface TabScanSnapshot {
  url: string;
  outcome: ScanOutcome;
}

/**
 * Stores per-tab scan outcomes keyed strictly by (tabId, exact URL) so switching tabs
 * or navigating within a tab never leaks one page's risk report onto another page.
 */
export class TabOutcomeStore {
  private readonly entries = new Map<number, TabScanSnapshot>();

  save(tabId: number | null | undefined, url: string, outcome: ScanOutcome): void {
    if (typeof tabId !== "number" || !url) return;
    this.entries.set(tabId, { url, outcome });
  }

  restoreForTab(tabId: number | null | undefined, currentUrl: string): ScanOutcome | null {
    if (typeof tabId !== "number" || !currentUrl) return null;
    const saved = this.entries.get(tabId);
    if (!saved) return null;
    // Exact URL match ensures SPA/Gmail hash navigations do not show stale results.
    if (saved.url !== currentUrl) {
      this.entries.delete(tabId);
      return null;
    }
    return saved.outcome;
  }

  handleUrlChange(tabId: number, nextUrl: string | undefined): boolean {
    if (nextUrl === undefined) return false;
    const saved = this.entries.get(tabId);
    if (saved && saved.url !== nextUrl) {
      this.entries.delete(tabId);
      return true;
    }
    return false;
  }

  removeTab(tabId: number): void {
    this.entries.delete(tabId);
  }

  get size(): number {
    return this.entries.size;
  }
}
