export type PageName =
  | "dashboard"
  | "alerts"
  | "events"
  | "imports"
  | "account"
  | "users"
  | "audit";

export type UserRole = "viewer" | "analyst" | "admin";

export interface CurrentUser {
  id: number;
  username: string;
  display_name: string;
  role: UserRole;
  is_active: boolean;
  last_login_at: string | null;
  created_at: string;
  updated_at: string;
  permissions: string[];
}

export interface AuthSession {
  id: number;
  user_id: number;
  created_at: string;
  last_seen_at: string;
  idle_expires_at: string;
  absolute_expires_at: string;
  revoked_at: string | null;
  ip_address: string;
  user_agent: string;
  is_current: boolean;
}

export interface AuditEvent {
  id: number;
  actor_user_id: number | null;
  actor_username: string;
  action: string;
  target_type: string;
  target_id: string | null;
  outcome: "success" | "failure";
  ip_address: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface ApiSuccess<T> {
  success: true;
  data: T;
}

export interface ApiError {
  success: false;
  error: string;
}

export interface AuthEvent {
  id: number;
  timestamp: string;
  event_timestamp: string | null;
  username: string;
  ip_address: string;
  event_type: "failed_password" | "accepted_password";
  is_invalid_user: boolean;
  raw_message: string;
}

export interface AlertSummary {
  id: number;
  alert_id: number;
  provider: string;
  model: string;
  summary: string;
  created_at: string;
  created?: boolean;
}

export interface MitreTechnique {
  technique_id: string;
  name: string;
  source_url: string;
  rationale: string;
  relationship: "related";
  supporting_source?: string;
  supporting_source_label?: string;
}

export interface KnowledgeCitation {
  id: number;
  document_id: number;
  chunk_index: number;
  content: string;
  title: string;
  organization: string;
  source_url: string;
  external_id: string;
  license_info: string;
  imported_at: string;
  retrieval_score: number;
}

export interface AlertEnrichment {
  id: number;
  alert_id: number;
  method: "local" | "ai";
  provider: string;
  model: string;
  observed_facts: string;
  explanation: string;
  mitre_techniques: MitreTechnique[];
  investigation_steps: string[];
  response_steps: string[];
  citations: KnowledgeCitation[];
  created_at: string;
  created?: boolean;
}

export type AlertStatus = "open" | "investigating" | "resolved" | "dismissed";
export type AlertDisposition =
  | "true_positive"
  | "false_positive"
  | "benign"
  | "duplicate"
  | "inconclusive";

export interface AlertNote {
  id: number;
  alert_id: number;
  author_user_id: number | null;
  author_username: string;
  body: string;
  created_at: string;
}

export interface Alert {
  id: number;
  alert_type:
    | "ssh_brute_force"
    | "password_spraying"
    | "successful_login_after_failures"
    | "invalid_user_enumeration";
  title: string;
  severity: "medium" | "high" | "critical";
  source_ip: string;
  event_count: number;
  distinct_username_count?: number | null;
  username?: string | null;
  window_start: string | null;
  window_end: string | null;
  successful_login_timestamp?: string | null;
  description: string;
  recommendation: string;
  created_at: string;
  status: AlertStatus;
  disposition: AlertDisposition | null;
  assigned_to: string | null;
  updated_at: string;
  resolved_at: string | null;
  summary?: AlertSummary | null;
  enrichment?: AlertEnrichment | null;
  notes?: AlertNote[];
}

export interface DashboardStats {
  total_events: number;
  total_alerts: number;
  alerts_by_severity: Record<string, number>;
  alerts_by_type: Record<string, number>;
  alerts_by_status: Record<string, number>;
  unassigned_alerts: number;
  failed_vs_successful_logins: {
    failed: number;
    successful: number;
  };
  most_active_source_ips: Array<{
    source_ip: string;
    event_count: number;
  }>;
}

export interface DetectionResult {
  detected_count: number;
  inserted_count: number;
  detected_by_type: Record<string, number>;
}

export interface LogImportErrorRecord {
  id: number;
  import_id: number;
  line_number: number;
  raw_line: string;
  reason: string;
}

export interface LogImport {
  id: number;
  original_filename: string;
  file_hash: string;
  file_size: number;
  total_lines: number;
  parsed_lines: number;
  rejected_lines: number;
  inserted_events: number;
  duplicate_events: number;
  detections_run: boolean;
  alerts_detected: number;
  alerts_inserted: number;
  status: "processing" | "completed" | "failed";
  error_message: string | null;
  imported_at: string;
  errors?: LogImportErrorRecord[];
}

export interface EventFilters {
  ip?: string;
  username?: string;
  event_type?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
}

export interface AlertFilters {
  severity?: string;
  alert_type?: string;
  source_ip?: string;
  status?: string;
  disposition?: string;
  assigned_to?: string;
  start_time?: string;
  end_time?: string;
  limit?: number;
}

export interface NotificationMessage {
  id: number;
  type: "success" | "error";
  message: string;
}
