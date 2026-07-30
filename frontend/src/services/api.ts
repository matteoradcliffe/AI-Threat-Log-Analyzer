import type {
  Alert,
  AlertDisposition,
  AlertEnrichment,
  AlertFilters,
  AlertNote,
  AlertStatus,
  AlertSummary,
  AuditEvent,
  ApiError,
  ApiSuccess,
  AuthSession,
  AuthEvent,
  CurrentUser,
  DashboardStats,
  DetectionResult,
  EventFilters,
  LogImport,
  UserRole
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

let csrfToken: string | null = null;
let csrfAuthenticated: boolean | null = null;
let csrfRequest: Promise<string> | null = null;
let unauthorizedHandler: (() => void) | null = null;

export function setUnauthorizedHandler(handler: (() => void) | null): void {
  unauthorizedHandler = handler;
}

export function clearAuthMemory(): void {
  csrfToken = null;
  csrfAuthenticated = null;
  csrfRequest = null;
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

async function parseResponse<T>(response: Response): Promise<T> {
  let payload: ApiSuccess<T> | ApiError;
  try {
    payload = (await response.json()) as ApiSuccess<T> | ApiError;
  } catch {
    throw new ApiRequestError("The API returned an unreadable response.", response.status);
  }
  if (!response.ok || !payload.success) {
    const message =
      "error" in payload ? payload.error : `API request failed (${response.status}).`;
    if (response.status === 401) {
      clearAuthMemory();
      unauthorizedHandler?.();
    }
    throw new ApiRequestError(message, response.status);
  }
  return payload.data;
}

async function fetchCsrf(): Promise<string> {
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/api/auth/csrf`, {
      headers: { Accept: "application/json" },
      credentials: "include"
    });
  } catch {
    throw new ApiRequestError(
      "API unavailable. Start the Flask service and try again."
    );
  }
  const data = await parseResponse<{
    csrf_token: string;
    authenticated: boolean;
  }>(response);
  csrfToken = data.csrf_token;
  csrfAuthenticated = data.authenticated;
  return csrfToken;
}

async function ensureCsrf(): Promise<string> {
  if (csrfToken) return csrfToken;
  if (!csrfRequest) {
    csrfRequest = fetchCsrf().finally(() => {
      csrfRequest = null;
    });
  }
  return csrfRequest;
}

async function requestData<T>(
  path: string,
  options: RequestInit = {}
): Promise<T> {
  const method = (options.method || "GET").toUpperCase();
  const headers = new Headers(options.headers);
  headers.set("Accept", "application/json");
  if (!["GET", "HEAD", "OPTIONS"].includes(method)) {
    headers.set("X-CSRF-Token", await ensureCsrf());
  }
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}${path}`, {
      ...options,
      headers,
      credentials: "include"
    });
  } catch {
    throw new ApiRequestError(
      "API unavailable. Start the Flask service and try again."
    );
  }

  return parseResponse<T>(response);
}

export function getErrorMessage(error: unknown): string {
  return error instanceof Error ? error.message : "An unexpected error occurred.";
}

export function getHealth(): Promise<{ status: string }> {
  return requestData("/api/health");
}

export async function login(
  username: string,
  password: string
): Promise<CurrentUser> {
  clearAuthMemory();
  await ensureCsrf();
  const result = await requestData<{
    user: CurrentUser;
    csrf_token: string;
  }>("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, password })
  });
  csrfToken = result.csrf_token;
  csrfAuthenticated = true;
  return result.user;
}

export async function getCurrentUser(): Promise<CurrentUser | null> {
  await ensureCsrf();
  if (!csrfAuthenticated) return null;
  return requestData("/api/auth/me");
}

export async function logout(): Promise<void> {
  await requestData("/api/auth/logout", { method: "POST" });
  clearAuthMemory();
}

export async function changePassword(
  currentPassword: string,
  newPassword: string
): Promise<void> {
  await requestData("/api/auth/change-password", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({
      current_password: currentPassword,
      new_password: newPassword
    })
  });
  clearAuthMemory();
}

export function getSessions(): Promise<AuthSession[]> {
  return requestData("/api/auth/sessions");
}

export function revokeSession(sessionId: number): Promise<{ revoked: boolean }> {
  return requestData(`/api/auth/sessions/${sessionId}`, { method: "DELETE" });
}

export interface UserFilters {
  search?: string;
  role?: UserRole | "";
  active?: boolean;
  limit?: number;
}

export function getUsers(filters: UserFilters = {}): Promise<CurrentUser[]> {
  return requestData(
    `/api/users${queryString({
      search: filters.search,
      role: filters.role,
      active: filters.active === undefined ? undefined : String(filters.active),
      limit: filters.limit
    })}`
  );
}

export function createUser(input: {
  username: string;
  display_name: string;
  password: string;
  role: UserRole;
}): Promise<CurrentUser> {
  return requestData("/api/users", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  });
}

export function updateUser(
  userId: number,
  input: { display_name?: string; role?: UserRole }
): Promise<CurrentUser> {
  return requestData(`/api/users/${userId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(input)
  });
}

export function setUserActive(
  userId: number,
  active: boolean
): Promise<CurrentUser> {
  return requestData(`/api/users/${userId}/${active ? "activate" : "deactivate"}`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: "{}"
  });
}

export function resetUserPassword(
  userId: number,
  newPassword: string
): Promise<{ password_reset: boolean; sessions_revoked: number }> {
  return requestData(`/api/users/${userId}/reset-password`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ new_password: newPassword })
  });
}

export function getUserSessions(userId: number): Promise<AuthSession[]> {
  return requestData(`/api/users/${userId}/sessions`);
}

export function revokeUserSessions(
  userId: number
): Promise<{ sessions_revoked: number }> {
  return requestData(`/api/users/${userId}/sessions`, { method: "DELETE" });
}

export function getAuditEvents(filters: {
  actor?: string;
  action?: string;
  outcome?: string;
  limit?: number;
} = {}): Promise<AuditEvent[]> {
  return requestData(
    `/api/audit-events${queryString({
      actor: filters.actor,
      action: filters.action,
      outcome: filters.outcome,
      limit: filters.limit
    })}`
  );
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
      status: filters.status,
      disposition: filters.disposition,
      assigned_to: filters.assigned_to,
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

export interface AlertWorkflowUpdate {
  status?: AlertStatus;
  disposition?: AlertDisposition | null;
  assigned_to?: string | null;
}

export function updateAlertWorkflow(
  alertId: number,
  update: AlertWorkflowUpdate
): Promise<Alert> {
  return requestData(`/api/alerts/${alertId}/workflow`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(update)
  });
}

export function updateAlertsWorkflow(
  alertIds: number[],
  update: AlertWorkflowUpdate
): Promise<Alert[]> {
  return requestData("/api/alerts/bulk-workflow", {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ alert_ids: alertIds, ...update })
  });
}

export function addAlertNote(alertId: number, body: string): Promise<AlertNote> {
  return requestData(`/api/alerts/${alertId}/notes`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ body })
  });
}

export async function exportAlerts(
  filters: AlertFilters,
  format: "csv" | "json"
): Promise<Blob> {
  const body: Record<string, string | number> = { format };
  Object.entries(filters).forEach(([key, value]) => {
    if (key !== "limit" && value !== undefined && value !== "") {
      body[key] = value;
    }
  });
  const headers = new Headers({ "Content-Type": "application/json" });
  headers.set("X-CSRF-Token", await ensureCsrf());
  let response: Response;
  try {
    response = await fetch(`${API_BASE_URL}/api/alerts/export`, {
      method: "POST",
      headers,
      credentials: "include",
      body: JSON.stringify(body)
    });
  } catch {
    throw new ApiRequestError(
      "API unavailable. Start the Flask service and try again."
    );
  }
  if (!response.ok) {
    await parseResponse<never>(response);
  }
  return response.blob();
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
