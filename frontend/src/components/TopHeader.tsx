import type { PageName } from "../types";

interface TopHeaderProps {
  page: PageName;
  apiOnline: boolean | null;
  detectionRunning: boolean;
  onRunDetections: () => void;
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
  }
};

export function TopHeader({
  page,
  apiOnline,
  detectionRunning,
  onRunDetections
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
        <button
          className="primary-button"
          type="button"
          onClick={onRunDetections}
          disabled={detectionRunning || apiOnline === false}
        >
          {detectionRunning ? "Running detections…" : "Run detections"}
        </button>
      </div>
    </header>
  );
}
