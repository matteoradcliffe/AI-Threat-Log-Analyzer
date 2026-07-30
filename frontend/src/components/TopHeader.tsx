import type { CurrentUser, PageName } from "../types";

interface TopHeaderProps {
  page: PageName;
  user: CurrentUser;
  apiOnline: boolean | null;
  detectionRunning: boolean;
  canRunDetections: boolean;
  onRunDetections: () => void;
  onAccount: () => void;
  onLogout: () => void;
}

const titles: Record<PageName, { title: string; description: string }> = {
  dashboard: {
    title: "Security overview",
    description: "Authentication telemetry and current detection posture"
  },
  alerts: {
    title: "Alert investigation",
    description: "Review rule-generated findings and analyst summaries"
  },
  events: {
    title: "Authentication events",
    description: "Search normalized SSH activity and supporting evidence"
  },
  imports: {
    title: "Import SSH logs",
    description: "Upload, validate, and track authentication-log ingestion"
  },
  account: {
    title: "Account security",
    description: "Manage your password and active server-side sessions"
  },
  users: {
    title: "User administration",
    description: "Create accounts, assign roles, and revoke access"
  },
  audit: {
    title: "Security audit log",
    description: "Review authentication and administrative activity"
  }
};

export function TopHeader({
  page,
  user,
  apiOnline,
  detectionRunning,
  canRunDetections,
  onRunDetections,
  onAccount,
  onLogout
}: TopHeaderProps) {
  const current = titles[page];
  return (
    <header className="top-header">
      <div>
        <span className="page-eyebrow">AI Threat Log Analyzer</span>
        <h1>{current.title}</h1>
        <p>{current.description}</p>
      </div>
      <div className="header-actions">
        <div
          className={`connection-pill ${
            apiOnline === true ? "online" : apiOnline === false ? "offline" : ""
          }`}
          aria-live="polite"
        >
          <span className="connection-dot" aria-hidden="true" />
          {apiOnline === true
            ? "API connected"
            : apiOnline === false
              ? "API unavailable"
              : "Checking API"}
        </div>
        {canRunDetections && (
          <button
            className="primary-button"
            type="button"
            onClick={onRunDetections}
            disabled={detectionRunning || apiOnline === false}
          >
            {detectionRunning ? "Running detections…" : "Run detections"}
          </button>
        )}
        <div className="user-menu" aria-label="Current user">
          <button
            className="user-button"
            type="button"
            aria-label={`Open account for ${user.display_name}`}
            onClick={onAccount}
          >
            <span>{user.display_name}</span>
            <small>{user.role}</small>
          </button>
          <button className="text-button" type="button" onClick={onLogout}>
            Sign out
          </button>
        </div>
      </div>
    </header>
  );
}
