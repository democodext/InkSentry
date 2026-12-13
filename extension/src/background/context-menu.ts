import { setPendingContextAction } from "../services/storage-service";

export const MENU_SCAN_LINK_ID = "inksentry-scan-link";
export const MENU_SCAN_SELECTION_ID = "inksentry-scan-selection";

export function registerContextMenus(): void {
  if (typeof chrome === "undefined" || !chrome.contextMenus) return;

  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({
      id: MENU_SCAN_LINK_ID,
      title: "Scan This Link with inkSentry",
      contexts: ["link"],
    });
    chrome.contextMenus.create({
      id: MENU_SCAN_SELECTION_ID,
      title: "Scan Selected Text / URL with inkSentry",
      contexts: ["selection"],
    });
  });
}

export async function handleContextMenuClick(
  info: chrome.contextMenus.OnClickData,
  tab?: chrome.tabs.Tab,
): Promise<void> {
  if (info.menuItemId === MENU_SCAN_LINK_ID && info.linkUrl) {
    await setPendingContextAction({
      actionType: "link",
      payload: info.linkUrl,
      pageUrl: tab?.url ?? null,
      createdAt: Date.now(),
    });
  } else if (info.menuItemId === MENU_SCAN_SELECTION_ID && info.selectionText) {
    await setPendingContextAction({
      actionType: "selection",
      payload: info.selectionText,
      pageUrl: tab?.url ?? null,
      createdAt: Date.now(),
    });
  } else {
    return;
  }

  if (chrome.action?.setBadgeText) {
    await chrome.action.setBadgeBackgroundColor({ color: "#6941C6" });
    await chrome.action.setBadgeText({ text: "1" });
  }

  // Open the global persistent Chrome Side Panel in response to the user context-menu gesture.
  if (typeof chrome !== "undefined" && chrome.sidePanel?.open && tab?.windowId !== undefined) {
    try {
      await chrome.sidePanel.open({ windowId: tab.windowId });
    } catch {
      // Fallback: panel may already be open or user gesture unavailable in edge cases.
    }
  }

  // Notify an already-open Side Panel immediately so it processes the queued link/selection.
  if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
    try {
      chrome.runtime.sendMessage({ type: "INKSENTRY_PENDING_ACTION" }, () => {
        void chrome.runtime.lastError;
      });
    } catch {
      // Side panel may not be mounted yet; it will consume pending action on mount.
    }
  }
}
