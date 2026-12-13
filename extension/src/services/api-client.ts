import type {
  ContentEnvelope,
  EmailAnalyzeRequest,
  ErrorResponse,
  GmailConnectResponse,
  GmailDisconnectResponse,
  GmailMessagesResponse,
  GmailStatusResponse,
  HealthResponse,
  RiskReportResponse,
  RiskStatus,
  UrlAnalyzeRequest,
  UserReportAssertionDTO,
  UserReportAssertionRequest,
} from "../types/api";
import { DEFAULT_EXTENSION_SETTINGS, type ExtensionSettings } from "../types/scan";
import { safeLogEvent } from "../utils/sanitization";
import { normalizeBackendUrl } from "../utils/validation";

const VALID_RISK_STATUSES = new Set<RiskStatus>([
  "KNOWN MALICIOUS",
  "HIGH RISK / SUSPICIOUS",
  "NEEDS VERIFICATION",
  "NO KNOWN THREAT DETECTED",
  "UNABLE TO VERIFY",
]);

export type ApiErrorKind =
  | "network_error"
  | "timeout"
  | "auth_error"
  | "rate_limited"
  | "payload_too_large"
  | "unsupported_stage"
  | "validation_error"
  | "invalid_response"
  | "server_error";

export class ApiClientError extends Error {
  readonly kind: ApiErrorKind;
  readonly statusCode: number | null;
  readonly backendCode: string | null;

  constructor(
    kind: ApiErrorKind,
    message: string,
    statusCode: number | null = null,
    backendCode: string | null = null,
  ) {
    super(message);
    this.name = "ApiClientError";
    this.kind = kind;
    this.statusCode = statusCode;
    this.backendCode = backendCode;
  }
}

export function isValidRiskReportResponse(value: unknown): value is RiskReportResponse {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  return (
    typeof v.scan_id === "string" &&
    typeof v.input_type === "string" &&
    typeof v.status === "string" &&
    VALID_RISK_STATUSES.has(v.status as RiskStatus) &&
    typeof v.summary === "string" &&
    Boolean(v.claims) &&
    typeof v.claims === "object" &&
    Array.isArray(v.findings) &&
    Array.isArray(v.urls) &&
    Array.isArray(v.checks_performed) &&
    Array.isArray(v.checks_not_performed) &&
    Array.isArray(v.confidence_limitations) &&
    typeof v.recommended_action === "string" &&
    typeof v.checked_at === "string"
  );
}

export function isValidHealthResponse(value: unknown): value is HealthResponse {
  if (!value || typeof value !== "object") return false;
  const v = value as Record<string, unknown>;
  const components = v.components as Record<string, unknown> | undefined;
  return (
    (v.status === "ok" || v.status === "degraded") &&
    typeof v.service === "string" &&
    typeof v.version === "string" &&
    typeof v.timestamp === "string" &&
    Boolean(components) &&
    typeof components?.database === "string"
  );
}

export type FetchLike = typeof fetch;

const TRANSIENT_RETRYABLE_STATUSES = new Set([502, 503, 504]);
const MAX_GET_TRANSIENT_RETRIES = 1;
const GET_RETRY_BACKOFF_MS = 80;

function sleepMs(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

export class InkSentryApiClient {
  private readonly baseUrl: string;
  private readonly apiToken: string;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;

  constructor(
    settings: Partial<ExtensionSettings> = {},
    fetchImpl: FetchLike = (...args) => globalThis.fetch(...args),
  ) {
    const rawBase = settings.backendBaseUrl ?? DEFAULT_EXTENSION_SETTINGS.backendBaseUrl;
    this.baseUrl = normalizeBackendUrl(rawBase);
    this.apiToken = (settings.apiToken ?? "").trim();
    this.timeoutMs = settings.requestTimeoutMs ?? DEFAULT_EXTENSION_SETTINGS.requestTimeoutMs;
    this.fetchImpl = fetchImpl;
  }

  async checkHealth(): Promise<HealthResponse> {
    const data = await this.requestJson("/api/v1/health", { method: "GET" });
    if (!isValidHealthResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend health endpoint returned an unexpected schema.",
      );
    }
    return data;
  }

  async analyzeUrl(payload: UrlAnalyzeRequest): Promise<RiskReportResponse> {
    const data = await this.requestJson("/api/v1/analyze/url", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!isValidRiskReportResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend returned an invalid RiskReportResponse payload.",
      );
    }
    return data;
  }

  async analyzeEnvelope(envelope: ContentEnvelope): Promise<RiskReportResponse> {
    const data = await this.requestJson("/api/v1/analyze", {
      method: "POST",
      body: JSON.stringify(envelope),
    });
    if (!isValidRiskReportResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend returned an invalid RiskReportResponse payload.",
      );
    }
    return data;
  }

  async analyzeEmail(payload: EmailAnalyzeRequest): Promise<RiskReportResponse> {
    const data = await this.requestJson("/api/v1/analyze/email", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!isValidRiskReportResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend returned an invalid RiskReportResponse payload.",
      );
    }
    return data;
  }

  async analyzeDocument(file: File, aiConsent = false): Promise<RiskReportResponse> {
    const formData = new FormData();
    formData.append("file", file);
    formData.append("consent_granted", "true");
    formData.append("ai_consent", String(aiConsent));
    const data = await this.requestJson("/api/v1/analyze/document", {
      method: "POST",
      body: formData,
    });
    if (!isValidRiskReportResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend returned an invalid RiskReportResponse payload.",
      );
    }
    return data;
  }

  async getGmailStatus(): Promise<GmailStatusResponse> {
    const data = await this.requestJson("/api/v1/integrations/gmail/status", {
      method: "GET",
    });
    if (!data || typeof data !== "object" || typeof (data as Record<string, unknown>).connected !== "boolean") {
      throw new ApiClientError("invalid_response", "Backend returned an invalid GmailStatusResponse payload.");
    }
    return data as GmailStatusResponse;
  }

  async connectGmail(): Promise<GmailConnectResponse> {
    const data = await this.requestJson("/api/v1/integrations/gmail/connect", {
      method: "POST",
    });
    if (!data || typeof data !== "object" || typeof (data as Record<string, unknown>).authorization_url !== "string") {
      throw new ApiClientError("invalid_response", "Backend returned an invalid GmailConnectResponse payload.");
    }
    return data as GmailConnectResponse;
  }

  async disconnectGmail(): Promise<GmailDisconnectResponse> {
    const data = await this.requestJson("/api/v1/integrations/gmail/disconnect", {
      method: "POST",
    });
    if (!data || typeof data !== "object" || typeof (data as Record<string, unknown>).disconnected !== "boolean") {
      throw new ApiClientError("invalid_response", "Backend returned an invalid GmailDisconnectResponse payload.");
    }
    return data as GmailDisconnectResponse;
  }

  async listGmailMessages(maxResults = 8, query?: string): Promise<GmailMessagesResponse> {
    const params = new URLSearchParams({ max_results: String(maxResults) });
    if (query && query.trim()) params.set("q", query.trim());
    const data = await this.requestJson(`/api/v1/integrations/gmail/messages?${params.toString()}`, {
      method: "GET",
    });
    if (!data || typeof data !== "object" || !Array.isArray((data as Record<string, unknown>).messages)) {
      throw new ApiClientError("invalid_response", "Backend returned an invalid GmailMessagesResponse payload.");
    }
    return data as GmailMessagesResponse;
  }

  async analyzeGmailMessage(
    messageId: string,
    aiConsent = false,
  ): Promise<RiskReportResponse> {
    const data = await this.requestJson("/api/v1/integrations/gmail/analyze", {
      method: "POST",
      body: JSON.stringify({
        message_id: messageId,
        consent_granted: true,
        ai_consent: aiConsent,
      }),
    });
    if (!isValidRiskReportResponse(data)) {
      throw new ApiClientError(
        "invalid_response",
        "Backend returned an invalid RiskReportResponse payload.",
      );
    }
    return data;
  }

  async submitScanFeedback(
    payload: UserReportAssertionRequest,
  ): Promise<UserReportAssertionDTO> {
    const data = await this.requestJson("/api/v1/reports/feedback", {
      method: "POST",
      body: JSON.stringify(payload),
    });
    if (!data || typeof data !== "object" || typeof (data as Record<string, unknown>).assertion_id !== "string") {
      throw new ApiClientError("invalid_response", "Backend returned an invalid UserReportAssertionDTO payload.");
    }
    return data as UserReportAssertionDTO;
  }

  private async requestJson(path: string, init: RequestInit): Promise<unknown> {
    const method = (init.method ?? "GET").toUpperCase();
    const maxAttempts = method === "GET" ? 1 + MAX_GET_TRANSIENT_RETRIES : 1;

    for (let attempt = 1; attempt <= maxAttempts; attempt += 1) {
      const controller = new AbortController();
      const timer = setTimeout(() => controller.abort(), this.timeoutMs);

      const headers: Record<string, string> = {
        Accept: "application/json",
      };
      if (init.body !== undefined && !(init.body instanceof FormData)) {
        headers["Content-Type"] = "application/json";
      }
      if (this.apiToken) {
        headers.Authorization = `Bearer ${this.apiToken}`;
      }

      let response: Response;
      try {
        response = await this.fetchImpl(`${this.baseUrl}${path}`, {
          ...init,
          headers,
          signal: controller.signal,
        });
      } catch (err) {
        clearTimeout(timer);
        if (err instanceof DOMException && err.name === "AbortError") {
          safeLogEvent("api_timeout", { path });
          throw new ApiClientError(
            "timeout",
            `Request to inkSentry backend timed out after ${Math.round(this.timeoutMs / 1000)}s.`,
          );
        }
        if (attempt < maxAttempts) {
          safeLogEvent("api_network_retry", { path, attempt });
          await sleepMs(GET_RETRY_BACKOFF_MS * attempt);
          continue;
        }
        safeLogEvent("api_network_error", { path });
        throw new ApiClientError(
          "network_error",
          "Unable to reach the inkSentry backend. Confirm the API server is running and CORS/permissions allow access.",
        );
      } finally {
        clearTimeout(timer);
      }

      if (attempt < maxAttempts && TRANSIENT_RETRYABLE_STATUSES.has(response.status)) {
        safeLogEvent("api_transient_status_retry", { path, status: response.status, attempt });
        await sleepMs(GET_RETRY_BACKOFF_MS * attempt);
        continue;
      }

      let parsedBody: unknown = null;
      try {
        parsedBody = await response.json();
      } catch {
        if (!response.ok) {
          throw new ApiClientError(
            "server_error",
            `Backend returned HTTP ${response.status} without a JSON body.`,
            response.status,
          );
        }
        throw new ApiClientError(
          "invalid_response",
          "Backend returned non-JSON response.",
          response.status,
        );
      }

      if (!response.ok) {
        throw this.mapErrorResponse(response.status, parsedBody);
      }

      return parsedBody;
    }

    throw new ApiClientError(
      "network_error",
      "Unable to reach the inkSentry backend. Confirm the API server is running and CORS/permissions allow access.",
    );
  }

  private mapErrorResponse(status: number, body: unknown): ApiClientError {
    const errBody = body as Partial<ErrorResponse> | null;
    const code = errBody?.error?.code ?? null;
    const message = errBody?.error?.message ?? `Request failed with HTTP ${status}.`;

    if (status === 401 || status === 403) {
      return new ApiClientError(
        "auth_error",
        "Authentication failed. Configure a valid inkSentry API token in extension Settings.",
        status,
        code,
      );
    }
    if (status === 413) {
      return new ApiClientError("payload_too_large", message, status, code);
    }
    if (status === 429) {
      return new ApiClientError(
        "rate_limited",
        "Rate limit exceeded. Wait briefly before starting another scan.",
        status,
        code,
      );
    }
    if (code === "UNSUPPORTED_INPUT_TYPE_FOR_STAGE") {
      return new ApiClientError("unsupported_stage", message, status, code);
    }
    if (status === 422 || status === 400) {
      return new ApiClientError("validation_error", message, status, code);
    }
    return new ApiClientError("server_error", message, status, code);
  }
}
