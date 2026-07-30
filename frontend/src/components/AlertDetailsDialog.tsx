import { useEffect, useRef, useState } from "react";
import type { Alert } from "../types";
import { formatDate, formatLabel } from "../utils/format";
import { SeverityBadge } from "./SeverityBadge";

interface AlertDetailsDialogProps {
  alert: Alert;
  canGenerate: boolean;
  onClose: () => void;
  onGenerateSummary: (alert: Alert, useAi: boolean) => Promise<Alert>;
  onGenerateEnrichment: (alert: Alert, useAi: boolean) => Promise<Alert>;
}

function safeSourceUrl(value: string): string | null {
  try {
    const parsed = new URL(value);
    return parsed.protocol === "https:" || parsed.protocol === "http:"
      ? parsed.toString()
      : null;
  } catch {
    return null;
  }
}

export function AlertDetailsDialog({
  alert: initialAlert,
  canGenerate,
  onClose,
  onGenerateSummary,
  onGenerateEnrichment
}: AlertDetailsDialogProps) {
  const [alert, setAlert] = useState(initialAlert);
  const [busyAction, setBusyAction] = useState<
    "summary-local" | "summary-ai" | "enrichment-local" | "enrichment-ai" | null
  >(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const closeButton = useRef<HTMLButtonElement>(null);
  const dialog = useRef<HTMLElement>(null);
  const previouslyFocused = useRef<HTMLElement | null>(
    document.activeElement instanceof HTMLElement ? document.activeElement : null
  );

  useEffect(() => {
    closeButton.current?.focus();
    const onKeyDown = (event: KeyboardEvent) => {
      if (event.key === "Escape") {
        event.preventDefault();
        onClose();
        return;
      }
      if (event.key !== "Tab" || !dialog.current) return;
      const focusable = Array.from(
        dialog.current.querySelectorAll<HTMLElement>(
          'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'
        )
      );
      if (!focusable.length) return;
      const first = focusable[0];
      const last = focusable[focusable.length - 1];
      if (event.shiftKey && document.activeElement === first) {
        event.preventDefault();
        last.focus();
      } else if (!event.shiftKey && document.activeElement === last) {
        event.preventDefault();
        first.focus();
      }
    };
    document.addEventListener("keydown", onKeyDown);
    return () => {
      document.removeEventListener("keydown", onKeyDown);
      previouslyFocused.current?.focus();
    };
  }, [onClose]);

  async function generate(useAi: boolean) {
    setBusyAction(useAi ? "summary-ai" : "summary-local");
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

  async function enrich(useAi: boolean) {
    setBusyAction(useAi ? "enrichment-ai" : "enrichment-local");
    setActionError(null);
    try {
      setAlert(await onGenerateEnrichment(alert, useAi));
    } catch (error) {
      setActionError(
        error instanceof Error ? error.message : "Alert enrichment failed."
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
        ref={dialog}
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
            {canGenerate && <div className="summary-actions">
              <button
                className="secondary-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => generate(false)}
              >
                {busyAction === "summary-local"
                  ? "Generating local summary…"
                  : "Generate local summary"}
              </button>
              <button
                className="primary-button ai-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => generate(true)}
              >
                {busyAction === "summary-ai"
                  ? "Contacting AI provider…"
                  : "Generate AI summary"}
              </button>
            </div>}
          </div>

          <div className="summary-panel enrichment-panel">
            <div className="section-heading compact">
              <div>
                <span className="page-eyebrow">Retrieved analyst guidance</span>
                <h3>Evidence-backed enrichment</h3>
              </div>
              {alert.enrichment && (
                <span className="summary-source">
                  {alert.enrichment.method === "ai" ? "AI-assisted" : "Local"} ·{" "}
                  {alert.enrichment.provider}/{alert.enrichment.model}
                </span>
              )}
            </div>

            {alert.enrichment ? (
              <div className="enrichment-content">
                <section>
                  <h4>Observed evidence</h4>
                  <p>{alert.enrichment.observed_facts}</p>
                </section>
                <section>
                  <h4>Possible interpretation</h4>
                  <p>{alert.enrichment.explanation}</p>
                </section>
                <section>
                  <h4>Related MITRE ATT&amp;CK techniques</h4>
                  {alert.enrichment.mitre_techniques.length ? (
                    <ul>
                      {alert.enrichment.mitre_techniques.map((technique) => {
                        const url = safeSourceUrl(technique.source_url);
                        return (
                          <li key={technique.technique_id}>
                            <strong>
                              {url ? (
                                <a href={url} target="_blank" rel="noreferrer">
                                  {technique.technique_id} {technique.name}
                                </a>
                              ) : (
                                `${technique.technique_id} ${technique.name}`
                              )}
                            </strong>
                            <span>{technique.rationale}</span>
                            <small>Related behavior; not a proven classification.</small>
                          </li>
                        );
                      })}
                    </ul>
                  ) : (
                    <p>No predefined related technique is available.</p>
                  )}
                </section>
                <section>
                  <h4>Investigation checklist</h4>
                  <ul>
                    {alert.enrichment.investigation_steps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </section>
                <section>
                  <h4>Response guidance</h4>
                  <ul>
                    {alert.enrichment.response_steps.map((step) => (
                      <li key={step}>{step}</li>
                    ))}
                  </ul>
                </section>
                <section className="source-list">
                  <h4>Retrieved sources</h4>
                  {alert.enrichment.citations.map((citation, index) => {
                    const url = safeSourceUrl(citation.source_url);
                    return (
                      <details key={`${citation.id}-${index}`}>
                        <summary>
                          [S{index + 1}] {citation.title} · {citation.organization}
                        </summary>
                        <p>{citation.content}</p>
                        <div className="source-meta">
                          <span>Score {citation.retrieval_score.toFixed(6)}</span>
                          <span>{citation.external_id}</span>
                          <span>Imported {citation.imported_at}</span>
                          <span>{citation.license_info}</span>
                          {url && (
                            <a href={url} target="_blank" rel="noreferrer">
                              Open official source
                            </a>
                          )}
                        </div>
                      </details>
                    );
                  })}
                </section>
              </div>
            ) : (
              <p className="summary-empty">
                No enrichment has been generated. Import the local knowledge base,
                then choose a method below.
              </p>
            )}

            {canGenerate && <div className="summary-actions">
              <button
                className="secondary-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => enrich(false)}
              >
                {busyAction === "enrichment-local"
                  ? "Retrieving local guidance..."
                  : "Generate local enrichment"}
              </button>
              <button
                className="primary-button ai-button"
                type="button"
                disabled={busyAction !== null}
                onClick={() => enrich(true)}
              >
                {busyAction === "enrichment-ai"
                  ? "Contacting AI provider..."
                  : "Generate AI enrichment"}
              </button>
            </div>}
          </div>
        </div>
      </section>
    </div>
  );
}
