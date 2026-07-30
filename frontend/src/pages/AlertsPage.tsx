import {
  FormEvent,
  KeyboardEvent,
  useCallback,
  useEffect,
  useMemo,
  useRef,
  useState
} from "react";

import { AlertDetailsDialog } from "../components/AlertDetailsDialog";
import { PageFeedback } from "../components/PageFeedback";
import { SeverityBadge } from "../components/SeverityBadge";
import {
  addAlertNote,
  exportAlerts,
  generateEnrichment,
  generateSummary,
  getAlert,
  getAlerts,
  getErrorMessage,
  updateAlertsWorkflow,
  updateAlertWorkflow,
} from "../services/api";
import type {
  Alert,
  AlertDisposition,
  AlertFilters,
  AlertStatus,
  NotificationMessage
} from "../types";
import { formatDate, formatLabel, normalizeDateTimeInput } from "../utils/format";

interface AlertsPageProps {
  refreshToken: number;
  canGenerate: boolean;
  canTriage: boolean;
  onNotify: (notification: NotificationMessage) => void;
}

const EMPTY_FILTERS: AlertFilters = {
  severity: "",
  alert_type: "",
  source_ip: "",
  status: "",
  disposition: "",
  assigned_to: "",
  start_time: "",
  end_time: "",
  limit: 100,
};

export function AlertsPage({
  refreshToken,
  canGenerate,
  canTriage,
  onNotify
}: AlertsPageProps) {
  const [draftFilters, setDraftFilters] = useState<AlertFilters>(EMPTY_FILTERS);
  const [filters, setFilters] = useState<AlertFilters>(EMPTY_FILTERS);
  const [search, setSearch] = useState("");
  const [alerts, setAlerts] = useState<Alert[]>([]);
  const [selectedAlert, setSelectedAlert] = useState<Alert | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");
  const [selectedIds, setSelectedIds] = useState<Set<number>>(new Set());
  const [bulkStatus, setBulkStatus] = useState<AlertStatus>("investigating");
  const [bulkDisposition, setBulkDisposition] = useState<
    AlertDisposition | ""
  >("");
  const [bulkAssignee, setBulkAssignee] = useState("");
  const [bulkBusy, setBulkBusy] = useState(false);
  const requestSerial = useRef(0);

  const loadAlerts = useCallback(async () => {
    const serial = ++requestSerial.current;
    setLoading(true);
    setError("");
    try {
      const result = await getAlerts(filters);
      if (serial === requestSerial.current) {
        setAlerts(result);
        setSelectedIds(new Set());
      }
    } catch (requestError) {
      if (serial === requestSerial.current) {
        setError(getErrorMessage(requestError));
      }
    } finally {
      if (serial === requestSerial.current) setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    void loadAlerts();
  }, [loadAlerts, refreshToken]);

  const visibleAlerts = useMemo(() => {
    const query = search.trim().toLowerCase();
    if (!query) {
      return alerts;
    }

    return alerts.filter((alert) =>
      [
        alert.alert_type,
        alert.source_ip,
        alert.username ?? "",
        alert.severity,
        alert.status,
        alert.disposition ?? "",
        alert.assigned_to ?? "",
        String(alert.id),
      ].some((value) => value.toLowerCase().includes(query)),
    );
  }, [alerts, search]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (
      draftFilters.start_time &&
      draftFilters.end_time &&
      draftFilters.start_time > draftFilters.end_time
    ) {
      setValidationError("Start time must be before end time.");
      return;
    }
    setValidationError("");
    setFilters({
      ...draftFilters,
      start_time: normalizeDateTimeInput(draftFilters.start_time ?? ""),
      end_time: normalizeDateTimeInput(draftFilters.end_time ?? ""),
    });
  }

  function resetFilters() {
    setDraftFilters(EMPTY_FILTERS);
    setFilters(EMPTY_FILTERS);
    setSearch("");
    setValidationError("");
  }

  function openFromKeyboard(event: KeyboardEvent<HTMLTableRowElement>, alert: Alert) {
    if (event.key === "Enter" || event.key === " ") {
      event.preventDefault();
      setSelectedAlert(alert);
    }
  }

  function toggleSelection(alertId: number) {
    setSelectedIds((current) => {
      const next = new Set(current);
      if (next.has(alertId)) next.delete(alertId);
      else next.add(alertId);
      return next;
    });
  }

  function toggleAllVisible() {
    setSelectedIds((current) => {
      const visibleIds = visibleAlerts.map((alert) => alert.id);
      const allSelected = visibleIds.every((id) => current.has(id));
      const next = new Set(current);
      visibleIds.forEach((id) => {
        if (allSelected) next.delete(id);
        else next.add(id);
      });
      return next;
    });
  }

  async function applyBulkWorkflow() {
    if (!selectedIds.size) return;
    setBulkBusy(true);
    try {
      const updated = await updateAlertsWorkflow(Array.from(selectedIds), {
        status: bulkStatus,
        disposition: bulkDisposition || null,
        assigned_to: bulkAssignee.trim() || null
      });
      const updatedById = new Map(updated.map((alert) => [alert.id, alert]));
      setAlerts((current) =>
        current.map((alert) => {
          const updatedAlert = updatedById.get(alert.id);
          return updatedAlert ? { ...alert, ...updatedAlert } : alert;
        })
      );
      setSelectedIds(new Set());
      onNotify({
        id: Date.now(),
        type: "success",
        message: `${updated.length} alert${updated.length === 1 ? "" : "s"} updated.`
      });
    } catch (requestError) {
      onNotify({
        id: Date.now(),
        type: "error",
        message: getErrorMessage(requestError)
      });
    } finally {
      setBulkBusy(false);
    }
  }

  async function downloadExport(format: "csv" | "json") {
    try {
      const blob = await exportAlerts(filters, format);
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `alerts.${format}`;
      link.hidden = true;
      document.body.appendChild(link);
      link.click();
      link.remove();
      window.setTimeout(() => URL.revokeObjectURL(url), 0);
      onNotify({
        id: Date.now(),
        type: "success",
        message: `Alert ${format.toUpperCase()} export created.`
      });
    } catch (requestError) {
      onNotify({
        id: Date.now(),
        type: "error",
        message: getErrorMessage(requestError)
      });
    }
  }

  async function handleWorkflow(
    alert: Alert,
    update: {
      status?: AlertStatus;
      disposition?: AlertDisposition | null;
      assigned_to?: string | null;
    }
  ): Promise<Alert> {
    await updateAlertWorkflow(alert.id, update);
    const refreshed = await getAlert(alert.id);
    setAlerts((current) =>
      current.map((item) => (item.id === alert.id ? refreshed : item))
    );
    setSelectedAlert(refreshed);
    onNotify({
      id: Date.now(),
      type: "success",
      message: `Alert #${alert.id} workflow updated.`
    });
    return refreshed;
  }

  async function handleNote(alert: Alert, body: string): Promise<Alert> {
    await addAlertNote(alert.id, body);
    const refreshed = await getAlert(alert.id);
    setSelectedAlert(refreshed);
    onNotify({
      id: Date.now(),
      type: "success",
      message: `Note added to alert #${alert.id}.`
    });
    return refreshed;
  }

  async function handleSummary(alert: Alert, useAi: boolean): Promise<Alert> {
    try {
      await generateSummary(alert.id, useAi);
      const refreshed = await getAlert(alert.id);
      setAlerts((current) =>
        current.map((currentAlert) =>
          currentAlert.id === alert.id ? refreshed : currentAlert,
        ),
      );
      setSelectedAlert(refreshed);
      onNotify({
        id: Date.now(),
        type: "success",
        message: useAi
          ? "AI summary created successfully."
          : "Local rule-based summary created successfully.",
      });
      return refreshed;
    } catch (requestError) {
      const message = getErrorMessage(requestError);
      onNotify({ id: Date.now(), type: "error", message });
      throw requestError;
    }
  }

  async function handleEnrichment(alert: Alert, useAi: boolean): Promise<Alert> {
    try {
      await generateEnrichment(alert.id, useAi);
      const refreshed = await getAlert(alert.id);
      setAlerts((current) =>
        current.map((currentAlert) =>
          currentAlert.id === alert.id ? refreshed : currentAlert,
        ),
      );
      setSelectedAlert(refreshed);
      onNotify({
        id: Date.now(),
        type: "success",
        message: useAi
          ? "AI-assisted enrichment created successfully."
          : "Local evidence-backed enrichment created successfully.",
      });
      return refreshed;
    } catch (requestError) {
      const message = getErrorMessage(requestError);
      onNotify({ id: Date.now(), type: "error", message });
      throw requestError;
    }
  }

  return (
    <section className="page-section" aria-labelledby="alerts-heading">
      <div className="section-heading">
        <div>
          <p className="page-eyebrow">Investigation queue</p>
          <h2 id="alerts-heading">Alerts</h2>
          <p>Review rule-generated security findings and request analyst summaries.</p>
        </div>
        <span className="result-count">{visibleAlerts.length} shown</span>
      </div>

      <form className="filter-panel" onSubmit={applyFilters} noValidate>
        <label className="search-field">
          <span>Search alerts</span>
          <input
            type="search"
            value={search}
            onChange={(event) => setSearch(event.target.value)}
            placeholder="IP, type, username, severity…"
          />
        </label>
        <label>
          <span>Severity</span>
          <select
            value={draftFilters.severity}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, severity: event.target.value }))
            }
          >
            <option value="">All severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
        </label>
        <label>
          <span>Alert type</span>
          <select
            value={draftFilters.alert_type}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, alert_type: event.target.value }))
            }
          >
            <option value="">All alert types</option>
            <option value="ssh_brute_force">SSH brute force</option>
            <option value="password_spraying">Password spraying</option>
            <option value="successful_login_after_failures">
              Successful login after failures
            </option>
            <option value="invalid_user_enumeration">Invalid user enumeration</option>
          </select>
        </label>
        <label>
          <span>Source IP</span>
          <input
            value={draftFilters.source_ip}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, source_ip: event.target.value }))
            }
            placeholder="192.0.2.10"
          />
        </label>
        <label>
          <span>Workflow status</span>
          <select
            value={draftFilters.status}
            onChange={(event) =>
              setDraftFilters((current) => ({
                ...current,
                status: event.target.value
              }))
            }
          >
            <option value="">All statuses</option>
            <option value="open">Open</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="dismissed">Dismissed</option>
          </select>
        </label>
        <label>
          <span>Disposition</span>
          <select
            value={draftFilters.disposition}
            onChange={(event) =>
              setDraftFilters((current) => ({
                ...current,
                disposition: event.target.value
              }))
            }
          >
            <option value="">All dispositions</option>
            <option value="true_positive">True positive</option>
            <option value="false_positive">False positive</option>
            <option value="benign">Benign</option>
            <option value="duplicate">Duplicate</option>
            <option value="inconclusive">Inconclusive</option>
          </select>
        </label>
        <label>
          <span>Assigned analyst</span>
          <input
            value={draftFilters.assigned_to}
            onChange={(event) =>
              setDraftFilters((current) => ({
                ...current,
                assigned_to: event.target.value
              }))
            }
            placeholder="analyst username"
          />
        </label>
        <label>
          <span>Start time</span>
          <input
            type="datetime-local"
            value={draftFilters.start_time}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, start_time: event.target.value }))
            }
          />
        </label>
        <label>
          <span>End time</span>
          <input
            type="datetime-local"
            value={draftFilters.end_time}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, end_time: event.target.value }))
            }
          />
        </label>
        <div className="filter-actions">
          <button className="button button-primary" type="submit">
            Apply filters
          </button>
          <button className="button button-secondary" type="button" onClick={resetFilters}>
            Reset
          </button>
        </div>
        {validationError && (
          <p className="form-error" role="alert">
            {validationError}
          </p>
        )}
      </form>

      <div className="queue-actions">
        <div>
          <button
            className="button button-secondary"
            type="button"
            onClick={() => void downloadExport("csv")}
          >
            Export CSV
          </button>
          <button
            className="button button-secondary"
            type="button"
            onClick={() => void downloadExport("json")}
          >
            Export JSON
          </button>
        </div>
        {canTriage && (
          <div className="bulk-triage" aria-label="Bulk alert triage">
            <strong>{selectedIds.size} selected</strong>
            <select
              aria-label="Bulk status"
              value={bulkStatus}
              onChange={(event) =>
                setBulkStatus(event.target.value as AlertStatus)
              }
            >
              <option value="open">Open</option>
              <option value="investigating">Investigating</option>
              <option value="resolved">Resolved</option>
              <option value="dismissed">Dismissed</option>
            </select>
            <select
              aria-label="Bulk disposition"
              value={bulkDisposition}
              onChange={(event) =>
                setBulkDisposition(event.target.value as AlertDisposition | "")
              }
            >
              <option value="">No disposition</option>
              <option value="true_positive">True positive</option>
              <option value="false_positive">False positive</option>
              <option value="benign">Benign</option>
              <option value="duplicate">Duplicate</option>
              <option value="inconclusive">Inconclusive</option>
            </select>
            <input
              aria-label="Bulk assignee"
              value={bulkAssignee}
              onChange={(event) => setBulkAssignee(event.target.value)}
              placeholder="Assignee or blank"
            />
            <button
              className="button button-primary"
              type="button"
              disabled={!selectedIds.size || bulkBusy}
              onClick={() => void applyBulkWorkflow()}
            >
              {bulkBusy ? "Updating…" : "Apply triage"}
            </button>
          </div>
        )}
      </div>

      {loading || error ? (
        <PageFeedback loading={loading} error={error} onRetry={() => void loadAlerts()} />
      ) : visibleAlerts.length === 0 ? (
        <PageFeedback
          empty
          emptyTitle="No alerts found"
          emptyMessage="Try adjusting the filters or run detections to check for new findings."
        />
      ) : (
        <div className="table-card">
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  {canTriage && (
                    <th>
                      <input
                        type="checkbox"
                        aria-label="Select all visible alerts"
                        checked={
                          visibleAlerts.length > 0 &&
                          visibleAlerts.every((alert) => selectedIds.has(alert.id))
                        }
                        onChange={toggleAllVisible}
                      />
                    </th>
                  )}
                  <th>ID</th>
                  <th>Alert type</th>
                  <th>Severity</th>
                  <th>Source IP</th>
                  <th>Events</th>
                  <th>Status</th>
                  <th>Assigned</th>
                  <th>Window start</th>
                  <th>Window end</th>
                  <th>Summary</th>
                </tr>
              </thead>
              <tbody>
                {visibleAlerts.map((alert) => (
                  <tr
                    className="clickable-row"
                    key={alert.id}
                    tabIndex={0}
                    onClick={() => setSelectedAlert(alert)}
                    onKeyDown={(event) => openFromKeyboard(event, alert)}
                    aria-label={`Open alert ${alert.id}`}
                  >
                    {canTriage && (
                      <td onClick={(event) => event.stopPropagation()}>
                        <input
                          type="checkbox"
                          aria-label={`Select alert ${alert.id}`}
                          checked={selectedIds.has(alert.id)}
                          onChange={() => toggleSelection(alert.id)}
                        />
                      </td>
                    )}
                    <td>#{alert.id}</td>
                    <td className="primary-cell">{formatLabel(alert.alert_type)}</td>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td className="mono">{alert.source_ip}</td>
                    <td>{alert.event_count}</td>
                    <td>
                      <span className={`workflow-status status-${alert.status}`}>
                        {formatLabel(alert.status)}
                      </span>
                    </td>
                    <td>{alert.assigned_to || "Unassigned"}</td>
                    <td>{formatDate(alert.window_start)}</td>
                    <td>{formatDate(alert.window_end)}</td>
                    <td>
                      <span
                        className={`summary-status ${
                          alert.summary ? "summary-status-ready" : ""
                        }`}
                      >
                        {alert.summary ? "Available" : "Not generated"}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}

      {selectedAlert && (
        <AlertDetailsDialog
          alert={selectedAlert}
          canGenerate={canGenerate}
          canTriage={canTriage}
          onClose={() => setSelectedAlert(null)}
          onGenerateSummary={handleSummary}
          onGenerateEnrichment={handleEnrichment}
          onUpdateWorkflow={handleWorkflow}
          onAddNote={handleNote}
        />
      )}
    </section>
  );
}
