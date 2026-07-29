export type PageName = "dashboard" | "alerts" | "events";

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
  summary?: AlertSummary | null;
}

export interface DashboardStats {
  total_events: number;
  total_alerts: number;
  alerts_by_severity: Record<string, number>;
  alerts_by_type: Record<string, number>;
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
  start_time?: string;
  end_time?: string;
  limit?: number;
}

export interface NotificationMessage {
  id: number;
  type: "success" | "error";
  message: string;
}
