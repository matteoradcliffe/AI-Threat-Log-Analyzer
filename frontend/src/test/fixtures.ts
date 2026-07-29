import type { Alert, AlertSummary, AuthEvent, DashboardStats } from "../types";

export const summaryFixture: AlertSummary = {
  id: 4,
  alert_id: 1,
  provider: "local",
  model: "rule-based",
  summary: "Rule-based summary: repeated failed SSH authentication was observed.",
  created_at: "2026-07-29T14:10:00",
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
  summary: null,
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
  failed_vs_successful_logins: { failed: 36, successful: 6 },
  most_active_source_ips: [
    { source_ip: "192.0.2.10", event_count: 18 },
    { source_ip: "198.51.100.7", event_count: 9 },
  ],
};
