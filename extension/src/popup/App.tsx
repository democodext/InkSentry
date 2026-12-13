import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import {
  AlertCircle,
  ArrowLeft,
  ChevronRight,
  FileText,
  Info,
  Mail,
  MessageSquareText,
} from "lucide-react";
import { ApiClientError, InkSentryApiClient } from "../services/api-client";
import { ScanService } from "../services/scan-service";
import { closeInkSentrySidePanel, TabOutcomeStore } from "../services/side-panel";
import {
  appendScanHistory,
  clearScanHistory,
  consumePendingContextAction,
  loadScanHistory,
  loadSettings,
  saveSettings,
} from "../services/storage-service";
import type {
  GmailMessageSummaryDTO,
  GmailStatusResponse,
  HealthResponse,
} from "../types/api";
import {
  DEFAULT_EXTENSION_SETTINGS,
  type ExtensionSettings,
  type ScanHistoryItem,
  type ScanOutcome,
} from "../types/scan";
import { applyThemeToDocument, nextThemeMode } from "../utils/theme";
import { classifyActiveTab } from "../utils/validation";
import { ActivePageCard } from "./components/ActivePageCard";
import { CommSecurityPanel } from "./components/CommSecurityPanel";
import { HistoryPanel, RecentHistoryStrip } from "./components/HistoryPanel";
import { type LinkSourceChannel, LinkScanPanel } from "./components/LinkScanPanel";
import { ManualScanPanel } from "./components/ManualScanPanel";
import { ReportSkeleton } from "./components/ReportSkeleton";
import { RiskReportPanel } from "./components/RiskReportPanel";
import { SecurityPipelineDiagram } from "./components/SecurityPipelineDiagram";
import { TopBar } from "./components/TopBar";
import type { LiveScanStage } from "./components/visual-helpers";

type ActiveTabMode = "scanner" | "comm" | "manual" | "history";

interface ActiveTabMeta {
  id: number | null;
  windowId: number | null;
  title: string;
  url: string;
  favIconUrl?: string | null;
}

const DEFAULT_ACTIVE_TITLE = "Active browser tab";
const RECONNECT_BACKOFF_MS = [3000, 6000, 12000] as const;

function resolveTabMeta(
  tab: chrome.tabs.Tab | undefined,
  fallbackWindowId: number | null,
  previousTitle?: string,
): ActiveTabMeta {
  if (!tab) {
    return {
      id: null,
      windowId: fallbackWindowId,
      title: "No active tab",
      url: "",
    };
  }
  const nextUrl = (tab.url || tab.pendingUrl || "").trim();
  const explicitTitle = (tab.title || "").trim();
  const reusablePrevTitle =
    previousTitle && previousTitle !== "No active tab" && previousTitle !== DEFAULT_ACTIVE_TITLE
      ? previousTitle
      : "";
  let fallbackTitle = DEFAULT_ACTIVE_TITLE;
  if (nextUrl) {
    try {
      const parsed = new URL(nextUrl);
      fallbackTitle = parsed.host || nextUrl;
    } catch {
      fallbackTitle = nextUrl;
    }
  }
  return {
    id: tab.id ?? null,
    windowId: typeof tab.windowId === "number" ? tab.windowId : fallbackWindowId,
    title: explicitTitle || reusablePrevTitle || fallbackTitle,
    url: nextUrl,
    favIconUrl: typeof tab.favIconUrl === "string" ? tab.favIconUrl : null,
  };
}

export interface PopupAppProps {
  initialSettings?: ExtensionSettings;
  scanServiceOverride?: ScanService;
  apiClientOverride?: InkSentryApiClient;
}

export function App({
  initialSettings,
  scanServiceOverride,
  apiClientOverride,
}: PopupAppProps = {}) {
  const [settings, setSettings] = useState<ExtensionSettings>(
    initialSettings ?? DEFAULT_EXTENSION_SETTINGS,
  );
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [healthError, setHealthError] = useState<string | null>(null);
  const [activeTabInfo, setActiveTabInfo] = useState<ActiveTabMeta>({
    id: null,
    windowId: null,
    title: "No active tab",
    url: "",
  });
  const [panelNotice, setPanelNotice] = useState<string | null>(null);

  const [mode, setMode] = useState<ActiveTabMode>("scanner");
  const [linkInput, setLinkInput] = useState("");
  const [linkSource, setLinkSource] = useState<LinkSourceChannel>("web");
  const [manualInput, setManualInput] = useState("");
  const [history, setHistory] = useState<ScanHistoryItem[]>([]);
  const [availableHistoryIds, setAvailableHistoryIds] = useState<Set<string>>(() => new Set());

  // Stage 4 Communication Security & Document state
  const [gmailStatus, setGmailStatus] = useState<GmailStatusResponse | null>(null);
  const [gmailMessages, setGmailMessages] = useState<GmailMessageSummaryDTO[]>([]);
  const [emailSender, setEmailSender] = useState("");
  const [emailReplyTo, setEmailReplyTo] = useState("");
  const [emailSubject, setEmailSubject] = useState("");
  const [emailBody, setEmailBody] = useState("");
  const [emailHeaders, setEmailHeaders] = useState("");

  const [isScanning, setIsScanning] = useState(false);
  const [scanStage, setScanStage] = useState<LiveScanStage>("idle");
  const [progressLabel, setProgressLabel] = useState<string>("");
  const [errorBanner, setErrorBanner] = useState<string | null>(null);
  const [isAuthError, setIsAuthError] = useState(false);
  const [isRetryableError, setIsRetryableError] = useState(false);
  const [outcome, setOutcome] = useState<ScanOutcome | null>(null);
  const [evidenceViewOpen, setEvidenceViewOpen] = useState(false);

  const tabOutcomeStoreRef = useRef(new TabOutcomeStore());
  const sessionReportsRef = useRef(new Map<string, ScanOutcome>());
  const activeTabRef = useRef<ActiveTabMeta>(activeTabInfo);
  activeTabRef.current = activeTabInfo;
  const tabSyncSeqRef = useRef(0);
  const scanSeqRef = useRef(0);
  const panelWindowIdRef = useRef<number | null>(null);

  const healthRef = useRef<HealthResponse | null>(health);
  healthRef.current = health;
  const healthErrorRef = useRef<string | null>(healthError);
  healthErrorRef.current = healthError;
  const isRetryableErrorRef = useRef(isRetryableError);
  isRetryableErrorRef.current = isRetryableError;
  const healthSeqRef = useRef(0);
  const reconnectAttemptRef = useRef(0);
  const reconnectTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  const apiClient = useMemo(
    () => apiClientOverride ?? new InkSentryApiClient(settings),
    [apiClientOverride, settings],
  );
  const apiClientRef = useRef(apiClient);
  apiClientRef.current = apiClient;
  const scanService = useMemo(
    () => scanServiceOverride ?? new ScanService(apiClient, undefined, settings.aiConsent),
    [apiClient, scanServiceOverride, settings.aiConsent],
  );
  const scanServiceRef = useRef(scanService);
  scanServiceRef.current = scanService;

  const clearReconnectTimer = useCallback(() => {
    if (reconnectTimerRef.current !== null) {
      clearTimeout(reconnectTimerRef.current);
      reconnectTimerRef.current = null;
    }
  }, []);

  const verifyBackendHealth = useCallback(
    async (resetBudget = false) => {
      clearReconnectTimer();
      if (resetBudget) {
        reconnectAttemptRef.current = 0;
      }
      const seq = ++healthSeqRef.current;
      try {
        const res = await apiClientRef.current.checkHealth();
        if (seq !== healthSeqRef.current) return;
        reconnectAttemptRef.current = 0;
        setHealth(res);
        setHealthError(null);
        if (isRetryableErrorRef.current) {
          setErrorBanner(null);
          setIsRetryableError(false);
        }
      } catch (err) {
        if (seq !== healthSeqRef.current) return;
        setHealth(null);
        const msg = err instanceof Error ? err.message : "Backend offline";
        setHealthError(msg);
        if (err instanceof ApiClientError && err.kind === "auth_error") {
          // Do not auto-retry auth failures on /health.
          return;
        }
        const attemptIdx = reconnectAttemptRef.current;
        if (attemptIdx < RECONNECT_BACKOFF_MS.length) {
          reconnectAttemptRef.current = attemptIdx + 1;
          const delay = RECONNECT_BACKOFF_MS[attemptIdx]!;
          reconnectTimerRef.current = setTimeout(() => {
            reconnectTimerRef.current = null;
            void verifyBackendHealth(false);
          }, delay);
        }
      }
    },
    [clearReconnectTimer],
  );

  const scheduleReconnectIfIdle = useCallback(() => {
    if (reconnectTimerRef.current !== null) return;
    const attemptIdx = reconnectAttemptRef.current;
    if (attemptIdx >= RECONNECT_BACKOFF_MS.length) return;
    reconnectAttemptRef.current = attemptIdx + 1;
    const delay = RECONNECT_BACKOFF_MS[attemptIdx]!;
    reconnectTimerRef.current = setTimeout(() => {
      reconnectTimerRef.current = null;
      void verifyBackendHealth(false);
    }, delay);
  }, [verifyBackendHealth]);

  const commitOutcomeForActiveTab = useCallback(
    (nextOutcome: ScanOutcome, tabId = activeTabRef.current.id, tabUrl = activeTabRef.current.url) => {
      tabOutcomeStoreRef.current.save(tabId, tabUrl, nextOutcome);
      const scanId =
        nextOutcome.kind === "page_scan"
          ? nextOutcome.primaryReport.scan_id
          : nextOutcome.kind === "link_scan"
            ? nextOutcome.report.scan_id
            : null;
      if (scanId) {
        sessionReportsRef.current.set(scanId, nextOutcome);
        if (sessionReportsRef.current.size > 20) {
          const oldestKey = sessionReportsRef.current.keys().next().value;
          if (oldestKey) sessionReportsRef.current.delete(oldestKey);
        }
        setAvailableHistoryIds(new Set(sessionReportsRef.current.keys()));
      }
      // Only update visible outcome if the panel is still focused on the same tab/URL
      if (tabId === activeTabRef.current.id && tabUrl === activeTabRef.current.url) {
        setOutcome(nextOutcome);
      } else if (tabId === null) {
        setOutcome(nextOutcome);
      }
    },
    [],
  );

  const handleError = useCallback(
    (err: unknown) => {
      if (err instanceof ApiClientError) {
        setErrorBanner(err.message);
        const isAuth = err.kind === "auth_error";
        const isRetryable = err.kind === "network_error" || err.kind === "timeout";
        setIsAuthError(isAuth);
        setIsRetryableError(isRetryable);
        if (isRetryable) {
          setHealth(null);
          setHealthError(err.message);
          scheduleReconnectIfIdle();
        } else if (isAuth && healthErrorRef.current !== null) {
          // 401/403 proves the backend is reachable; do not masquerade as Offline.
          setHealthError(null);
        }
      } else if (err instanceof Error) {
        setErrorBanner(err.message);
        setIsAuthError(false);
        setIsRetryableError(false);
      } else {
        setErrorBanner("An unexpected error occurred during scanning.");
        setIsAuthError(false);
        setIsRetryableError(false);
      }
    },
    [scheduleReconnectIfIdle],
  );

  const runTrackedScan = useCallback(
    async <T,>(
      label: string,
      fn: (isCurrent: () => boolean) => Promise<T>,
      initialStage: LiveScanStage = "source",
    ): Promise<T | null> => {
      const seq = ++scanSeqRef.current;
      const isCurrent = () => seq === scanSeqRef.current;
      setIsScanning(true);
      setScanStage(initialStage);
      setProgressLabel(label);
      setErrorBanner(null);
      setIsAuthError(false);
      setIsRetryableError(false);
      setOutcome(null);
      try {
        const value = await fn(isCurrent);
        if (isCurrent()) {
          if (healthErrorRef.current !== null || healthRef.current === null) {
            setHealthError(null);
            reconnectAttemptRef.current = 0;
            clearReconnectTimer();
            void verifyBackendHealth(true);
          }
        }
        return value;
      } catch (err) {
        if (isCurrent()) {
          handleError(err);
        }
        return null;
      } finally {
        if (isCurrent()) {
          setIsScanning(false);
          setScanStage("idle");
          setProgressLabel("");
        }
      }
    },
    [clearReconnectTimer, handleError, verifyBackendHealth],
  );

  const processPendingContext = useCallback(
    async (serviceOverride?: ScanService) => {
      const pending = await consumePendingContextAction();
      if (!pending) return;

      if (typeof chrome !== "undefined" && chrome.runtime?.sendMessage) {
        chrome.runtime.sendMessage({ type: "INKSENTRY_CLEAR_BADGE" }, () => {
          void chrome.runtime.lastError;
        });
      }
      if (pending.actionType === "link") {
        setMode("scanner");
        setLinkInput(pending.payload);
        const activeService = serviceOverride ?? scanServiceRef.current;
        const snapTabId = activeTabRef.current.id;
        const snapTabUrl = activeTabRef.current.url;
        await runTrackedScan(
          "Checking link reputation and redirects...",
          async (isCurrent) => {
            const result = await activeService.scanUrl(
              pending.payload,
              "web",
              "link",
              setScanStage,
            );
            if (!isCurrent()) return;
            commitOutcomeForActiveTab(result, snapTabId, snapTabUrl);
            setHistory(await loadScanHistory());
          },
          "source",
        );
      } else {
        setMode("manual");
        setManualInput(pending.payload);
      }
    },
    [commitOutcomeForActiveTab, runTrackedScan],
  );

  useEffect(() => {
    let cancelled = false;
    async function bootstrap() {
      const loadedSettings = initialSettings ?? (await loadSettings());
      if (!cancelled) {
        setSettings(loadedSettings);
        applyThemeToDocument(loadedSettings.themeMode);
      }

      const loadedHistory = await loadScanHistory();
      if (!cancelled) setHistory(loadedHistory);

      if (typeof chrome !== "undefined" && chrome.tabs?.query) {
        try {
          let tabs = await chrome.tabs.query({ active: true, currentWindow: true });
          if (!tabs.length) {
            tabs = await chrome.tabs.query({ active: true, lastFocusedWindow: true });
          }
          const current = tabs[0];
          if (!cancelled && current) {
            const nextMeta = resolveTabMeta(current, panelWindowIdRef.current);
            panelWindowIdRef.current = nextMeta.windowId;
            setActiveTabInfo(nextMeta);
          }
        } catch {
          // Ignore tab query errors in restricted environments
        }
      }

      if (!cancelled) {
        const bootService = new ScanService(
          apiClientOverride ?? new InkSentryApiClient(loadedSettings),
          undefined,
          loadedSettings.aiConsent,
        );
        await processPendingContext(bootService);
      }
    }

    void bootstrap();

    // Persistent Side Panel listeners: sync active tab changes cleanly and process live context scans
    const handleTabActivated = async (activeInfo: chrome.tabs.TabActiveInfo) => {
      if (
        panelWindowIdRef.current !== null &&
        typeof activeInfo.windowId === "number" &&
        activeInfo.windowId !== panelWindowIdRef.current
      ) {
        return;
      }
      const seq = ++tabSyncSeqRef.current;
      try {
        const tabsApi = chrome.tabs;
        let tab =
          typeof tabsApi?.get === "function"
            ? await tabsApi.get(activeInfo.tabId)
            : undefined;
        if (!tab && typeof tabsApi?.query === "function") {
          const byWin =
            typeof activeInfo.windowId === "number"
              ? await tabsApi.query({ active: true, windowId: activeInfo.windowId })
              : [];
          tab = byWin[0] ?? (await tabsApi.query({ active: true, currentWindow: true }))[0];
        }
        if (cancelled || seq !== tabSyncSeqRef.current || !tab) return;
        const nextMeta = resolveTabMeta(tab, panelWindowIdRef.current);
        if (panelWindowIdRef.current === null && nextMeta.windowId !== null) {
          panelWindowIdRef.current = nextMeta.windowId;
        }
        setActiveTabInfo(nextMeta);
        setErrorBanner(null);
        setIsAuthError(false);
        setIsRetryableError(false);
        setPanelNotice(null);
        setEvidenceViewOpen(false);
        setOutcome(tabOutcomeStoreRef.current.restoreForTab(nextMeta.id, nextMeta.url));
      } catch {
        // Ignore transient closed-tab race
      }
    };

    const handleTabUpdated = (
      tabId: number,
      changeInfo: chrome.tabs.TabChangeInfo,
      tab: chrome.tabs.Tab,
    ) => {
      if (tabId !== activeTabRef.current.id) return;
      if (
        changeInfo.url === undefined &&
        changeInfo.title === undefined &&
        changeInfo.status !== "complete"
      ) {
        return;
      }

      const nextUrl = (
        changeInfo.url ??
        tab.url ??
        tab.pendingUrl ??
        activeTabRef.current.url
      ).trim();
      const nextMeta = resolveTabMeta(
        {
          ...tab,
          id: tabId,
          url: nextUrl,
          title: changeInfo.title ?? tab.title,
        },
        panelWindowIdRef.current,
        activeTabRef.current.title,
      );
      const urlEvicted = tabOutcomeStoreRef.current.handleUrlChange(
        tabId,
        changeInfo.url ?? (nextUrl !== activeTabRef.current.url ? nextUrl : undefined),
      );

      setActiveTabInfo(nextMeta);
      if (urlEvicted) {
        setEvidenceViewOpen(false);
        setOutcome(null);
        setErrorBanner(null);
        setIsAuthError(false);
        setIsRetryableError(false);
      }
    };

    const handleTabRemoved = (tabId: number) => {
      tabOutcomeStoreRef.current.removeTab(tabId);
      if (tabId === activeTabRef.current.id) {
        setActiveTabInfo({
          id: null,
          windowId: panelWindowIdRef.current,
          title: "No active tab",
          url: "",
        });
        setEvidenceViewOpen(false);
        setOutcome(null);
        setErrorBanner(null);
        setIsAuthError(false);
        setIsRetryableError(false);
      }
    };

    const handleRuntimeMessage = (message: unknown, sender?: chrome.runtime.MessageSender) => {
      if (
        typeof chrome !== "undefined" &&
        chrome.runtime?.id &&
        sender?.id &&
        sender.id !== chrome.runtime.id
      ) {
        return;
      }
      if (message && typeof message === "object" && (message as { type?: string }).type === "INKSENTRY_PENDING_ACTION") {
        void processPendingContext();
      }
    };

    const tabsApi = typeof chrome !== "undefined" ? chrome.tabs : undefined;
    const runtimeApi = typeof chrome !== "undefined" ? chrome.runtime : undefined;
    tabsApi?.onActivated?.addListener(handleTabActivated);
    tabsApi?.onUpdated?.addListener(handleTabUpdated);
    tabsApi?.onRemoved?.addListener(handleTabRemoved);
    runtimeApi?.onMessage?.addListener(handleRuntimeMessage);

    return () => {
      cancelled = true;
      tabsApi?.onActivated?.removeListener(handleTabActivated);
      tabsApi?.onUpdated?.removeListener(handleTabUpdated);
      tabsApi?.onRemoved?.removeListener(handleTabRemoved);
      runtimeApi?.onMessage?.removeListener(handleRuntimeMessage);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  useEffect(() => {
    applyThemeToDocument(settings.themeMode);

    const mediaQuery =
      typeof window !== "undefined" && typeof window.matchMedia === "function"
        ? window.matchMedia("(prefers-color-scheme: dark)")
        : null;
    const handleSystemThemeChange = () => {
      if (settings.themeMode === "system") {
        applyThemeToDocument("system");
      }
    };
    mediaQuery?.addEventListener?.("change", handleSystemThemeChange);

    return () => {
      mediaQuery?.removeEventListener?.("change", handleSystemThemeChange);
    };
  }, [settings.themeMode]);

  useEffect(() => {
    const handleStorageChanged = (
      changes: Record<string, chrome.storage.StorageChange>,
      areaName: string,
    ) => {
      if (areaName !== "local" || !changes.inksentry_settings?.newValue) return;
      void loadSettings().then((safe) => {
        setSettings(safe);
      });
    };
    const storageApi = typeof chrome !== "undefined" ? chrome.storage : undefined;
    storageApi?.onChanged?.addListener(handleStorageChanged);
    return () => {
      storageApi?.onChanged?.removeListener(handleStorageChanged);
    };
  }, []);

  useEffect(() => {
    setHealthError(null);
    void verifyBackendHealth(true);

    const handleWakeCheck = () => {
      if (
        healthErrorRef.current !== null &&
        (typeof document === "undefined" || document.visibilityState !== "hidden")
      ) {
        void verifyBackendHealth(true);
      }
    };
    if (typeof window !== "undefined") {
      window.addEventListener("focus", handleWakeCheck);
    }
    if (typeof document !== "undefined") {
      document.addEventListener("visibilitychange", handleWakeCheck);
    }

    return () => {
      healthSeqRef.current += 1;
      clearReconnectTimer();
      if (typeof window !== "undefined") {
        window.removeEventListener("focus", handleWakeCheck);
      }
      if (typeof document !== "undefined") {
        document.removeEventListener("visibilitychange", handleWakeCheck);
      }
    };
  }, [apiClient, clearReconnectTimer, verifyBackendHealth]);

  useEffect(() => {
    if (mode !== "comm") return;
    let cancelled = false;
    async function loadGmail() {
      try {
        const status = await apiClient.getGmailStatus();
        if (!cancelled) setGmailStatus(status);
      } catch {
        if (!cancelled) setGmailStatus(null);
      }
    }
    void loadGmail();
    return () => {
      cancelled = true;
    };
  }, [mode, apiClient]);

  async function refreshHistory() {
    setHistory(await loadScanHistory());
  }

  async function handleScanThisPage() {
    if (activeTabInfo.id === null) {
      setErrorBanner("No active browser tab found. Paste a link or message below.");
      return;
    }
    const targetTabId = activeTabInfo.id;
    const targetTabUrl = activeTabInfo.url;
    await runTrackedScan(
      "Inspecting visible page content, links, and risk signals...",
      async (isCurrent) => {
        const result = await scanService.scanCurrentPage(
          targetTabId,
          targetTabUrl,
          setScanStage,
        );
        if (!isCurrent()) return;
        const resolvedUrl = result.extracted.pageUrl || targetTabUrl;
        const resolvedTitle = result.extracted.pageTitle || activeTabRef.current.title;
        if (
          activeTabRef.current.id === targetTabId &&
          (resolvedUrl !== activeTabRef.current.url ||
            (result.extracted.pageTitle &&
              result.extracted.pageTitle !== activeTabRef.current.title))
        ) {
          const updatedMeta: ActiveTabMeta = {
            ...activeTabRef.current,
            title: resolvedTitle,
            url: resolvedUrl,
          };
          activeTabRef.current = updatedMeta;
          setActiveTabInfo(updatedMeta);
        }
        commitOutcomeForActiveTab(result, targetTabId, resolvedUrl);
        await refreshHistory();
      },
      "source",
    );
  }

  async function runLinkScan(
    targetUrl: string,
    sourceCtx: LinkSourceChannel,
    serviceInstance: ScanService = scanService,
  ) {
    const snapTabId = activeTabRef.current.id;
    const snapTabUrl = activeTabRef.current.url;
    await runTrackedScan(
      "Checking link reputation, domain records, and redirects...",
      async (isCurrent) => {
        const result = await serviceInstance.scanUrl(
          targetUrl,
          sourceCtx,
          "link",
          setScanStage,
        );
        if (!isCurrent()) return;
        commitOutcomeForActiveTab(result, snapTabId, snapTabUrl);
        await refreshHistory();
      },
      "source",
    );
  }

  async function handleManualSubmit() {
    const snapTabId = activeTabRef.current.id;
    const snapTabUrl = activeTabRef.current.url;
    await runTrackedScan(
      "Analyzing pasted content and claims...",
      async (isCurrent) => {
        const result = await scanService.submitManualScan(manualInput, setScanStage);
        if (!isCurrent()) return;
        commitOutcomeForActiveTab(result, snapTabId, snapTabUrl);
        if (result.kind === "link_scan") {
          await refreshHistory();
        }
      },
      "content",
    );
  }

  async function handleConnectGmail() {
    setErrorBanner(null);
    try {
      const started = await apiClient.connectGmail();
      if (typeof chrome !== "undefined" && chrome.tabs?.create) {
        await chrome.tabs.create({ url: started.authorization_url });
      }
    } catch (err) {
      handleError(err);
    }
  }

  async function handleLoadGmailMessages() {
    setIsScanning(true);
    setProgressLabel("Fetching user-selected recent Gmail headers...");
    setErrorBanner(null);
    try {
      const res = await apiClient.listGmailMessages(8);
      setGmailMessages(res.messages);
    } catch (err) {
      handleError(err);
    } finally {
      setIsScanning(false);
      setProgressLabel("");
    }
  }

  async function handleAnalyzeGmailMessage(messageId: string) {
    const snapTabId = activeTabRef.current.id;
    const snapTabUrl = activeTabRef.current.url;
    await runTrackedScan(
      "Checking selected Gmail message...",
      async (isCurrent) => {
        setScanStage("verification");
        const report = await apiClient.analyzeGmailMessage(messageId, settings.aiConsent);
        if (!isCurrent()) return;
        commitOutcomeForActiveTab({ kind: "link_scan", report }, snapTabId, snapTabUrl);
        await appendScanHistory({
          scanId: report.scan_id,
          inputLabel: report.claims.claimed_company || report.claims.sender_email || "gmail_email",
          status: report.status,
          checkedAt: report.checked_at,
          source: "manual",
        });
        await refreshHistory();
      },
      "content",
    );
  }

  async function handleDisconnectGmail() {
    setErrorBanner(null);
    try {
      await apiClient.disconnectGmail();
      setGmailMessages([]);
      setGmailStatus(await apiClient.getGmailStatus());
    } catch (err) {
      handleError(err);
    }
  }

  async function handleEmailSubmit() {
    if (!emailSubject.trim() || !emailBody.trim()) {
      setErrorBanner("Please provide both an email subject and email body.");
      return;
    }
    const snapTabId = activeTabRef.current.id;
    const snapTabUrl = activeTabRef.current.url;
    await runTrackedScan(
      "Checking email headers, links, and claims...",
      async (isCurrent) => {
        setScanStage("verification");
        const report = await apiClient.analyzeEmail({
          sender_email: emailSender.trim() || null,
          reply_to_email: emailReplyTo.trim() || null,
          subject: emailSubject.trim(),
          body_text: emailBody.trim(),
          raw_headers: emailHeaders.trim() || null,
          consent_granted: true,
          ai_consent: settings.aiConsent,
        });
        if (!isCurrent()) return;
        commitOutcomeForActiveTab({ kind: "link_scan", report }, snapTabId, snapTabUrl);
        await appendScanHistory({
          scanId: report.scan_id,
          inputLabel: report.claims.claimed_company || emailSubject.trim().slice(0, 40),
          status: report.status,
          checkedAt: report.checked_at,
          source: "manual",
        });
        await refreshHistory();
      },
      "content",
    );
  }

  async function handleDocumentUpload(file: File | undefined) {
    if (!file) return;
    const ext = file.name.includes(".") ? `.${file.name.split(".").pop()?.toLowerCase() ?? ""}` : "";
    const allowedExts = new Set([".pdf", ".txt", ".docx", ".jpg", ".jpeg", ".png"]);
    if (!allowedExts.has(ext)) {
      setErrorBanner(
        "Unsupported file format. Upload PDF, JPG, JPEG, PNG, DOCX, or TXT files.",
      );
      return;
    }
    if (file.size <= 0) {
      setErrorBanner("Uploaded file is empty (0 bytes).");
      return;
    }
    if (file.size > 5 * 1024 * 1024) {
      setErrorBanner("Uploaded file exceeds the 5 MB limit.");
      return;
    }
    const snapTabId = activeTabRef.current.id;
    const snapTabUrl = activeTabRef.current.url;
    await runTrackedScan(
      `Inspecting ${file.name}...`,
      async (isCurrent) => {
        setScanStage("verification");
        const report = await apiClient.analyzeDocument(file, settings.aiConsent);
        if (!isCurrent()) return;
        commitOutcomeForActiveTab({ kind: "link_scan", report }, snapTabId, snapTabUrl);
        await appendScanHistory({
          scanId: report.scan_id,
          inputLabel: file.name.slice(0, 48),
          status: report.status,
          checkedAt: report.checked_at,
          source: "manual",
        });
        await refreshHistory();
      },
      "content",
    );
  }

  function handleOpenHistoryReport(scanId: string) {
    const saved = sessionReportsRef.current.get(scanId);
    if (!saved) return;
    setEvidenceViewOpen(false);
    setOutcome(saved);
  }

  function openOptionsPage() {
    if (typeof chrome !== "undefined" && chrome.runtime?.openOptionsPage) {
      chrome.runtime.openOptionsPage();
    }
  }

  async function handleCycleTheme() {
    const next = nextThemeMode(settings.themeMode);
    const updated: ExtensionSettings = { ...settings, themeMode: next };
    setSettings(updated);
    applyThemeToDocument(next);
    await saveSettings(updated);
  }

  async function handleAiConsentChange(aiConsent: boolean) {
    const updated: ExtensionSettings = { ...settings, aiConsent };
    setSettings(updated);
    try {
      await saveSettings(updated);
    } catch {
      setErrorBanner("Unable to save the AI analysis preference.");
    }
  }

  async function handleClosePanel() {
    setPanelNotice(null);
    const res = await closeInkSentrySidePanel(panelWindowIdRef.current ?? activeTabInfo.windowId);
    if (!res.closed && res.guidance) {
      setPanelNotice(res.guidance);
    }
  }

  const tabStatus = classifyActiveTab(activeTabInfo.id, activeTabInfo.url);
  const pageRestricted = tabStatus.pageRestricted;
  const activeHostDisplay = tabStatus.hostDisplay;
  const showingReport =
    !isScanning && (outcome?.kind === "link_scan" || outcome?.kind === "page_scan");

  return (
    <div className="sidepanel-shell">
      <TopBar
        health={health}
        healthError={healthError}
        themeMode={settings.themeMode}
        onCycleTheme={() => void handleCycleTheme()}
        onOpenOptions={openOptionsPage}
        onClosePanel={() => void handleClosePanel()}
        onRetryHealth={() => void verifyBackendHealth(true)}
      />

      <main className="popup-body">
        {panelNotice && (
          <div className="notice-box" data-testid="panel-close-notice">
            <Info size={14} strokeWidth={1.75} style={{ flexShrink: 0, marginTop: "2px" }} aria-hidden="true" />
            <span>{panelNotice}</span>
          </div>
        )}

        <label
          style={{
            display: "flex",
            alignItems: "flex-start",
            gap: 8,
            padding: "8px 10px",
            borderRadius: 8,
            background: "var(--surface-secondary)",
            color: "var(--text-secondary)",
            fontSize: 11,
            lineHeight: 1.4,
          }}
        >
          <input
            type="checkbox"
            checked={settings.aiConsent}
            onChange={(event) => void handleAiConsentChange(event.currentTarget.checked)}
            aria-label="Allow AI analysis (sends scrubbed text to the AI provider)"
            style={{ margin: "1px 0 0", flexShrink: 0 }}
          />
          <span>Allow AI analysis (sends scrubbed text to the AI provider)</span>
        </label>

        {isScanning && (
          <>
            <SecurityPipelineDiagram
              phase={scanStage}
              title="Running Security Analysis"
            />
            <ReportSkeleton progressLabel={progressLabel} />
          </>
        )}

        {errorBanner && (
          <div className="alert-box" data-testid="error-banner" role="alert">
            <AlertCircle
              size={15}
              strokeWidth={1.75}
              style={{ flexShrink: 0, marginTop: "1px" }}
              aria-hidden="true"
            />
            <div style={{ flex: 1 }}>
              <div>{errorBanner}</div>
              {isAuthError && (
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ marginTop: "8px" }}
                  onClick={openOptionsPage}
                >
                  Open Settings to Configure Token
                </button>
              )}
              {isRetryableError && !isAuthError && (
                <button
                  type="button"
                  className="btn-secondary"
                  style={{ marginTop: "8px" }}
                  onClick={() => void verifyBackendHealth(true)}
                >
                  Retry Connection
                </button>
              )}
            </div>
          </div>
        )}

        {showingReport && outcome?.kind === "link_scan" && (
          <RiskReportPanel
            key={outcome.report.scan_id}
            report={outcome.report}
            sourceTitle={
              outcome.report.input_type === "email"
                ? emailSubject || undefined
                : undefined
            }
            sourceUrl={linkInput || undefined}
            evidenceOpen={evidenceViewOpen}
            onToggleEvidence={setEvidenceViewOpen}
            onBackToScanner={() => {
              setEvidenceViewOpen(false);
              setOutcome(null);
              setMode("scanner");
            }}
            onSubmitFeedback={(verdict, note) =>
              apiClient.submitScanFeedback({
                scan_id: outcome.report.scan_id,
                verdict,
                context_category: outcome.report.context_category,
                note: note ?? null,
              })
            }
          />
        )}

        {showingReport && outcome?.kind === "page_scan" && (
          <RiskReportPanel
            key={outcome.primaryReport.scan_id}
            report={outcome.primaryReport}
            sourceTitle={outcome.extracted.pageTitle}
            sourceUrl={outcome.extracted.pageUrl}
            sampledLinkReports={outcome.sampledLinkReports}
            evidenceOpen={evidenceViewOpen}
            onToggleEvidence={setEvidenceViewOpen}
            onBackToScanner={() => {
              setEvidenceViewOpen(false);
              setOutcome(null);
              setMode("scanner");
            }}
            onSubmitFeedback={(verdict, note) =>
              apiClient.submitScanFeedback({
                scan_id: outcome.primaryReport.scan_id,
                verdict,
                context_category: outcome.primaryReport.context_category,
                note: note ?? null,
              })
            }
          />
        )}

        {outcome?.kind === "unsupported_manual" && !isScanning && (
          <div className="notice-box" data-testid="unsupported-manual-notice">
            <Info
              size={15}
              strokeWidth={1.75}
              style={{ flexShrink: 0, marginTop: "1px" }}
              aria-hidden="true"
            />
            <div style={{ flex: 1 }}>
              <strong>Notice:</strong> {outcome.message}
              {outcome.extractedUrls.length > 0 && (
                <div>
                  <div style={{ marginTop: "8px", fontWeight: 600 }}>
                    Embedded URLs found — click to scan:
                  </div>
                  <div className="link-chip-row">
                    {outcome.extractedUrls.map((url) => (
                      <button
                        key={url}
                        type="button"
                        className="link-chip"
                        onClick={() => {
                          setMode("scanner");
                          setLinkInput(url);
                          void runLinkScan(url, "other");
                        }}
                      >
                        Scan {url.length > 42 ? `${url.slice(0, 42)}...` : url}
                      </button>
                    ))}
                  </div>
                </div>
              )}
            </div>
          </div>
        )}

        {!isScanning && !showingReport && mode === "scanner" && (
          <>
            <ActivePageCard
              title={activeTabInfo.title}
              url={activeTabInfo.url}
              hostDisplay={activeHostDisplay}
              favIconUrl={activeTabInfo.favIconUrl}
              pageRestricted={pageRestricted}
              isScanning={isScanning}
              onScanPage={() => void handleScanThisPage()}
            />

            <SecurityPipelineDiagram phase="idle" />

            <LinkScanPanel
              linkInput={linkInput}
              linkSource={linkSource}
              isScanning={isScanning}
              onLinkInputChange={setLinkInput}
              onLinkSourceChange={setLinkSource}
              onScanLink={() => void runLinkScan(linkInput, linkSource)}
            />

            <button
              type="button"
              className="secondary-entry-row"
              data-testid="open-other-inputs-btn"
              onClick={() => setMode("comm")}
            >
              <span style={{ display: "inline-flex", alignItems: "center", gap: 8, minWidth: 0 }}>
                <span className="breakdown-icon tone-neutral" style={{ width: 26, height: 26 }}>
                  <Mail size={13} strokeWidth={1.9} aria-hidden="true" />
                </span>
                <span style={{ minWidth: 0 }}>
                  <span style={{ display: "block", fontSize: 12.5, fontWeight: 600, color: "var(--text-primary)" }}>
                    Check email, message, or PDF
                  </span>
                  <span style={{ display: "block", fontSize: 11, color: "var(--text-secondary)" }}>
                    Gmail, pasted messages &amp; offer documents
                  </span>
                </span>
              </span>
              <ChevronRight size={15} strokeWidth={1.9} style={{ color: "var(--text-secondary)", flexShrink: 0 }} aria-hidden="true" />
            </button>

            <RecentHistoryStrip
              items={history}
              availableScanIds={availableHistoryIds}
              onOpenHistory={() => setMode("history")}
              onSelectItem={handleOpenHistoryReport}
            />
          </>
        )}

        {!isScanning && !showingReport && (mode === "comm" || mode === "manual") && (
          <>
            <div className="result-nav-bar">
              <button
                type="button"
                className="back-btn"
                onClick={() => setMode("scanner")}
              >
                <ArrowLeft size={13} strokeWidth={1.9} aria-hidden="true" />
                <span>Back to Scanner</span>
              </button>
              <span className="recent-time">Email, Text &amp; PDF</span>
            </div>

            <div
              className="mode-pills"
              style={{ gridTemplateColumns: "repeat(2, minmax(0, 1fr))" }}
              role="tablist"
              aria-label="Additional scan inputs"
            >
              <button
                type="button"
                role="tab"
                aria-selected={mode === "comm"}
                className={`mode-pill-btn ${mode === "comm" ? "active" : ""}`}
                onClick={() => setMode("comm")}
              >
                <FileText size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Email, Gmail &amp; PDF</span>
              </button>
              <button
                type="button"
                role="tab"
                aria-selected={mode === "manual"}
                className={`mode-pill-btn ${mode === "manual" ? "active" : ""}`}
                onClick={() => setMode("manual")}
              >
                <MessageSquareText size={12} strokeWidth={1.85} aria-hidden="true" />
                <span>Paste Message</span>
              </button>
            </div>

            {mode === "comm" ? (
              <CommSecurityPanel
                gmailStatus={gmailStatus}
                gmailMessages={gmailMessages}
                emailSender={emailSender}
                emailReplyTo={emailReplyTo}
                emailSubject={emailSubject}
                emailBody={emailBody}
                emailHeaders={emailHeaders}
                isScanning={isScanning}
                onConnectGmail={() => void handleConnectGmail()}
                onLoadGmailMessages={() => void handleLoadGmailMessages()}
                onAnalyzeGmailMessage={(id) => void handleAnalyzeGmailMessage(id)}
                onDisconnectGmail={() => void handleDisconnectGmail()}
                onDocumentUpload={(file) => void handleDocumentUpload(file)}
                onEmailSenderChange={setEmailSender}
                onEmailReplyToChange={setEmailReplyTo}
                onEmailSubjectChange={setEmailSubject}
                onEmailBodyChange={setEmailBody}
                onEmailHeadersChange={setEmailHeaders}
                onEmailSubmit={() => void handleEmailSubmit()}
              />
            ) : (
              <ManualScanPanel
                manualInput={manualInput}
                isScanning={isScanning}
                onManualInputChange={setManualInput}
                onSubmit={() => void handleManualSubmit()}
              />
            )}
          </>
        )}

        {!isScanning && !showingReport && mode === "history" && (
          <HistoryPanel
            items={history}
            availableScanIds={availableHistoryIds}
            onClear={() => void clearScanHistory().then(() => setHistory([]))}
            onBackToScanner={() => setMode("scanner")}
            onSelectItem={handleOpenHistoryReport}
          />
        )}
      </main>
    </div>
  );
}
