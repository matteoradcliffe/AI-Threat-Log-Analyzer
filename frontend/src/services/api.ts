import type {
  Alert,
  AlertEnrichment,
  AlertFilters,
  AlertSummary,
  ApiError,
  ApiSuccess,
  AuthEvent,
  DashboardStats,
  DetectionResult,
  EventFilters,
  LogImport
} from "../types";

const configuredBaseUrl = import.meta.env.VITE_API_BASE_URL?.trim();
const API_BASE_URL = (configuredBaseUrl || "http://127.0.0.1:5000").replace(
  /\/$/,
  ""
);

export class ApiRequestError extends Error {
  status?: number;

  constructor(message: string, status?: number) {
    super(message);
    this.name = "ApiRequestError";
    this.status = status;
  }
}

function queryString(
  values: Record<string, string | number | undefined>
): string {
  const parameters = new URLSearchParams();
  Object.entries(values).forEach(([key, value]) => {
    if (value !== undefined && value !== "") {
      parameters.set(key, String(value));
    }
  });
  const encoded = parameters.toString();
  return encoded ? `?${encoded}` : "";
}

async function requestData<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers: {
        Accept: "application/json",
        ...options.headers
      }
    });
  } catch {
    throw new ApiRequestError(
      "API unavailable. Start the Flask service and try again."
    );
  }

  let payload: ApiSuccess<T> | ApiError;
  try {
    payload = (await response.json()) as ApiSuccess<T> | ApiError;
  } catch {
    throw new ApiRequestError("The API returned an unreadable response.", response.status);
  }

  if (!response.ok || !payload.success) {
    const message =
      "error" in payload ? payload.error : `API request failed (${response.status}).`;
    throw new ApiRequestError(message, response.status);
  }
  return payload.data;
}

export function getErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "An unexpected error occurred.";
}

export function getHealth(): Promise<{ status: string }> {
  return requestData("/api/health");
}

export function getStats(): Promise<DashboardStats> {
  return requestData("/api/stats");
}

export function getEvents(filters: EventFilters = {}): Promise<AuthEvent[]> {
  return requestData(
    `/api/events${queryString({
      ip: filters.ip,
      username: filters.username,
      event_type: filters.event_type,
      start_time: filters.start_time,
      end_time: filters.end_time,
      limit: filters.limit
    })}`
  );
}

export function getEvent(eventId: number): Promise<AuthEvent> {
  return requestData(`/api/events/${eventId}`);
}

async function getAlertList(filters: AlertFilters = {}): Promise<Alert[]> {
  return requestData(
    `/api/alerts${queryString({
      severity: filters.severity,
      alert_type: filters.alert_type,
      source_ip: filters.source_ip,
      start_time: filters.start_time,
      end_time: filters.end_time,
      limit: filters.limit
    })}`
  );
}

export function getAlert(alertId: number): Promise<Alert> {
  return requestData(`/api/alerts/${alertId}`);
}

export async function getAlerts(filters: AlertFilters = {}): Promise<Alert[]> {
  const alerts = await getAlertList(filters);
  return Promise.all(alerts.map((alert) => getAlert(alert.id)));
}

export function runDetections(): Promise<DetectionResult> {
  return requestData("/api/detections/run", { method: "POST" });
}

export function generateSummary(
  alertId: number,
  useAi = false
): Promise<AlertSummary> {
  return requestData(`/api/alerts/${alertId}/summarize`, {
    method: "POST",
    ...(useAi
      ? {
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({ use_ai: true })
        }
      : {})
  });
}

export function getAlertEnrichment(
  alertId: number
): Promise<AlertEnrichment | null> {
  return requestData(`/api/alerts/${alertId}/enrichment`);
}

export function generateEnrichment(
  alertId: number,
  useAi = false
): Promise<AlertEnrichment> {
  return requestData(`/api/alerts/${alertId}/enrich`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ use_ai: useAi })
  });
}

export function uploadLog(
  file: File,
  runDetections = true,
  defaultYear = 2026
): Promise<LogImport> {
  const form = new FormData();
  form.set("file", file);
  form.set("run_detections", String(runDetections));
  form.set("default_year", String(defaultYear));
  return requestData("/api/imports", { method: "POST", body: form });
}

export function getImports(
  limit = 50,
  status?: LogImport["status"]
): Promise<LogImport[]> {
  return requestData(
    `/api/imports${queryString({ limit, status })}`
  );
}

export function getImport(importId: number): Promise<LogImport> {
  return requestData(`/api/imports/${importId}`);
}
