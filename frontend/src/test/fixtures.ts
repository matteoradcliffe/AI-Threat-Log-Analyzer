import type {
  Alert,
  AlertEnrichment,
  AlertSummary,
  AuthEvent,
  DashboardStats,
  LogImport,
  CurrentUser,
  AuthSession,
  AuditEvent
} from "../types";

export const currentUserFixture: CurrentUser = {
  id: 1,
  username: "admin",
  display_name: "Administrator",
  role: "admin",
  is_active: true,
  last_login_at: "2026-07-29T15:00:00Z",
  created_at: "2026-07-29T14:00:00Z",
  updated_at: "2026-07-29T15:00:00Z",
  permissions: [
    "view_dashboard",
    "view_events",
    "view_alerts",
    "view_imports",
    "manage_own_account",
    "upload_logs",
    "run_detections",
    "triage_alerts",
    "generate_summaries",
    "generate_enrichments",
    "manage_users",
    "manage_all_sessions",
    "view_audit_logs"
  ]
};

export const sessionFixture: AuthSession = {
  id: 4,
  user_id: 1,
  created_at: "2026-07-29T15:00:00Z",
  last_seen_at: "2026-07-29T15:05:00Z",
  idle_expires_at: "2026-07-29T15:35:00Z",
  absolute_expires_at: "2026-07-30T03:00:00Z",
  revoked_at: null,
  ip_address: "127.0.0.1",
  user_agent: "Test browser",
  is_current: true
};

export const auditFixture: AuditEvent = {
  id: 8,
  actor_user_id: 1,
  actor_username: "admin",
  action: "login_success",
  target_type: "session",
  target_id: "4",
  outcome: "success",
  ip_address: "127.0.0.1",
  metadata: {},
  created_at: "2026-07-29T15:00:00Z"
};

export const summaryFixture: AlertSummary = {
  id: 4,
  alert_id: 1,
  provider: "local",
  model: "rule-based",
  summary: "Rule-based summary: repeated failed SSH authentication was observed.",
  created_at: "2026-07-29T14:10:00",
};

export const enrichmentFixture: AlertEnrichment = {
  id: 9,
  alert_id: 1,
  method: "local",
  provider: "local",
  model: "fts5-rules-v1",
  observed_facts:
    "The detector observed 8 related events from 192.0.2.10 for alice.",
  explanation:
    "The pattern may be consistent with credential guessing, but does not prove compromise. [S1]",
  mitre_techniques: [
    {
      technique_id: "T1110",
      name: "Brute Force",
      source_url: "https://attack.mitre.org/techniques/T1110/",
      rationale: "Repeated failures resemble credential guessing.",
      relationship: "related",
      supporting_source: "Brute Force",
      supporting_source_label: "S1"
    }
  ],
  investigation_steps: ["Validate the source and affected account."],
  response_steps: ["Preserve logs before authorized containment."],
  citations: [
    {
      id: 2,
      document_id: 1,
      chunk_index: 0,
      content: "Repeated SSH failures can be consistent with brute force.",
      title: "Brute Force",
      organization: "MITRE ATT&CK",
      source_url: "https://attack.mitre.org/techniques/T1110/",
      external_id: "T1110",
      license_info: "MITRE attribution",
      imported_at: "2026-07-29",
      retrieval_score: 2.451
    }
  ],
  created_at: "2026-07-29T14:20:00"
};

export const alertFixture: Alert = {
  id: 1,
  alert_type: "ssh_brute_force",
  title: "Possible SSH brute force",
  severity: "high",
  source_ip: "192.0.2.10",
  event_count: 8,
  distinct_username_count: 1,
  username: "alice",
  window_start: "2026-07-29T13:00:00",
  window_end: "2026-07-29T13:04:00",
  successful_login_timestamp: null,
  description: "Eight failed password events were observed in four minutes.",
  recommendation: "Review the source IP and affected account activity.",
  created_at: "2026-07-29T13:05:00",
  status: "open",
  disposition: null,
  assigned_to: null,
  updated_at: "2026-07-29T13:05:00",
  resolved_at: null,
  summary: null,
  enrichment: null,
  notes: [],
};

export const eventFixture: AuthEvent = {
  id: 12,
  timestamp: "Jul 29 13:00:01",
  event_timestamp: "2026-07-29T13:00:01",
  username: "alice",
  ip_address: "192.0.2.10",
  event_type: "failed_password",
  is_invalid_user: false,
  raw_message: "Failed password for alice from 192.0.2.10",
};

export const statsFixture: DashboardStats = {
  total_events: 42,
  total_alerts: 7,
  alerts_by_severity: { high: 3, medium: 4 },
  alerts_by_type: { ssh_brute_force: 3, password_spraying: 4 },
  alerts_by_status: { open: 5, investigating: 2 },
  unassigned_alerts: 4,
  failed_vs_successful_logins: { failed: 36, successful: 6 },
  most_active_source_ips: [
    { source_ip: "192.0.2.10", event_count: 18 },
    { source_ip: "198.51.100.7", event_count: 9 },
  ],
};

export const importFixture: LogImport = {
  id: 21,
  original_filename: "mixed_auth.log",
  file_hash: "0123456789abcdef0123456789abcdef",
  file_size: 620,
  total_lines: 6,
  parsed_lines: 2,
  rejected_lines: 4,
  inserted_events: 2,
  duplicate_events: 0,
  detections_run: true,
  alerts_detected: 1,
  alerts_inserted: 1,
  status: "completed",
  error_message: null,
  imported_at: "2026-07-29T15:00:00",
  errors: [
    {
      id: 1,
      import_id: 21,
      line_number: 2,
      raw_line: "<script>alert('not rendered')</script>",
      reason: "Unsupported SSH authentication log format"
    }
  ]
};
