import { useEffect, useRef, useState } from "react";
import type { Alert } from "../types";
import { formatDate, formatLabel } from "../utils/format";
import { SeverityBadge } from "./SeverityBadge";

interface AlertDetailsDialogProps {
  alert: Alert;
  onClose: () => void;
  onGenerateSummary: (alert: Alert, useAi: boolean) => Promise<Alert>;
}

export function AlertDetailsDialog({
  alert: initialAlert,
  onClose,
  onGenerateSummary
}: AlertDetailsDialogProps) {
  const [alert, setAlert] = useState(initialAlert);
  const [busyAction, setBusyAction] = useState<"local" | "ai" | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const closeButton = useRef<HTMLButtonElement>(null);

  useEffect(() => {
    closeButton.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") onClose();
    };
    document.addEventListener("keydown", onKeyDown);
    return () => document.removeEventListener("keydown", onKeyDown);
  }, [onClose]);

  async function generate(useAi: boolean) {
    setBusyAction(useAi ? "ai" : "local");
    setActionError(null);
    try {
      setAlert(await onGenerateSummary(alert, useAi));
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "Summary generation failed."
      );
    } finally {
      setBusyAction(null);
    }
  }

  return (
    <div
      className="dialog-backdrop"
      role="presentation"
      onMouseDown={(event) => {
        if (event.target === event.currentTarget) onClose();
      }}
    >
      <section
        className="alert-dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="alert-dialog-title"
      >
        <div className="dialog-header">
          <div>
            <span className="page-eyebrow">Alert #{alert.id}</span>
            <h2 id="alert-dialog-title">{alert.title}</h2>
          </div>
          <button
            className="icon-button"
            type="button"
            onClick={onClose}
            ref={closeButton}
            aria-label="Close alert details"
          >
            ×
          </button>
        </div>

        <div className="dialog-body">
          <div className="detail-grid">
            <div>
              <span>Severity</span>
              <SeverityBadge severity={alert.severity} />
            </div>
            <div>
              <span>Alert type</span>
              <strong>{formatLabel(alert.alert_type)}</strong>
            </div>
            <div>
              <span>Source IP</span>
              <strong className="mono">{alert.source_ip}</strong>
            </div>
            <div>
              <span>Related events</span>
              <strong>{alert.event_count}</strong>
            </div>
            <div>
              <span>Username</span>
              <strong>{alert.username || "Not recorded"}</strong>
            </div>
            <div>
              <span>Created</span>
              <strong>{formatDate(alert.created_at)}</strong>
            </div>
          </div>

          <div className="timeline-card">
            <div>
              <span>Window start</span>
              <strong>{formatDate(alert.window_start)}</strong>
            </div>
            <span className="timeline-line" aria-hidden="true" />
            <div>
              <span>Window end</span>
              <strong>{formatDate(alert.window_end)}</strong>
            </div>
          </div>

          <div className="detail-copy">
            <div>
              <h3>Observed rule evidence</h3>
              <p>{alert.description}</p>
            </div>
            <div>
              <h3>Recommended investigation</h3>
              <p>{alert.recommendation}</p>
            </div>
          </div>

          <div className="summary-panel">
            <div className="section-heading compact">
              <div>
                <span className="page-eyebrow">Analyst context</span>
                <h3>Threat summary</h3>
              </div>
              {alert.summary && (
                <span className="summary-source">
                  {alert.summary.provider}/{alert.summary.model}
                </span>
              )}
            </div>
            {alert.summary ? (
              <p className="summary-text">{alert.summary.summary}</p>
            ) : (
              <p className="summary-empty">
                No summary has been generated for this alert.
              </p>
            )}
            {actionError && (
              <div className="inline-error" role="alert">
                {actionError}
              </div>
            )}
            <div className="summary-actions">
              <button
                className="secondary-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => generate(false)}
              >
                {busyAction === "local"
                  ? "Generating local summary…"
                  : "Generate local summary"}
              </button>
              <button
                className="primary-button ai-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => generate(true)}
              >
                {busyAction === "ai"
                  ? "Contacting AI provider…"
                  : "Generate AI summary"}
              </button>
            </div>
          </div>
        </div>
      </section>
    </div>
  );
}
