import { handleContextMenuClick, registerContextMenus } from "./context-menu";

export function configureSidePanelBehavior(): void {
  if (typeof chrome !== "undefined" && chrome.sidePanel?.setPanelBehavior) {
    void chrome.sidePanel.setPanelBehavior({ openPanelOnActionClick: true }).catch(() => {
      // Ignore if running in a test environment or unsupported Chrome build.
    });
  }
}

if (typeof chrome !== "undefined" && chrome.runtime) {
  configureSidePanelBehavior();

  chrome.runtime.onInstalled?.addListener(() => {
    registerContextMenus();
    configureSidePanelBehavior();
  });

  chrome.runtime.onStartup?.addListener(() => {
    configureSidePanelBehavior();
  });

  chrome.contextMenus?.onClicked?.addListener((info, tab) => {
    void handleContextMenuClick(info, tab);
  });

  chrome.runtime.onMessage?.addListener((message, sender, sendResponse) => {
    if (chrome.runtime.id && sender?.id && sender.id !== chrome.runtime.id) {
      return false;
    }
    if (message && typeof message === "object" && message.type === "INKSENTRY_CLEAR_BADGE") {
      if (chrome.action?.setBadgeText) {
        void chrome.action.setBadgeText({ text: "" });
      }
      sendResponse({ ok: true });
      return false;
    }
    return false;
  });
}
