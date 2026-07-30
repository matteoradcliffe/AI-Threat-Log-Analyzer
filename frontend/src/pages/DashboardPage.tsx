import { useCallback, useEffect, useMemo, useState } from "react";
import { getAlerts, getErrorMessage, getStats } from "../services/api";
import type { Alert, DashboardStats, PageName } from "../types";
import { formatDate, formatLabel } from "../utils/format";
import { PageFeedback } from "../components/PageFeedback";
import { SeverityBadge } from "../components/SeverityBadge";

interface DashboardPageProps {
  refreshToken: number;
  onNavigate: (page: PageName) => void;
}

function MetricCard({
  label,
  value,
  detail,
  tone
}: {
  label: string;
  value: number;
  detail: string;
  tone: string;
}) {
  return (
    <article className={`metric-card ${tone}`}>
      <div className="metric-topline">
        <span>{label}</span>
        <span className="metric-signal" aria-hidden="true" />
      </div>
      <strong>{value.toLocaleString()}</strong>
      <p>{detail}</p>
    </article>
  );
}

function BarGroup({
  values,
  colorMode
}: {
  values: Record<string, number>;
  colorMode: "severity" | "type";
}) {
  const entries = Object.entries(values).sort((a, b) => b[1] - a[1]);
  const maximum = Math.max(1, ...entries.map(([, value]) => value));
  if (!entries.length) {
    return <p className="chart-empty">No grouped alert data yet.</p>;
  }
  return (
    <div className="bar-chart">
      {entries.map(([label, value]) => (
        <div className="bar-row" key={label}>
          <div className="bar-label">
            <span>{formatLabel(label)}</span>
            <strong>{value}</strong>
          </div>
          <div className="bar-track">
            <span
              className={`bar-fill ${colorMode}-${label}`}
              style={{ width: `${Math.max(6, (value / maximum) * 100)}%` }}
            />
          </div>
        </div>
      ))}
    </div>
  );
}

export function DashboardPage({
  refreshToken,
  onNavigate
}: DashboardPageProps) {
  const [stats, setStats] = useState<DashboardStats | null>(null);
  const [recentAlerts, setRecentAlerts] = useState<Alert[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const [nextStats, alerts] = await Promise.all([
        getStats(),
        getAlerts({ limit: 6 })
      ]);
      setStats(nextStats);
      setRecentAlerts(alerts.slice().reverse());
    } catch (loadError) {
      setError(getErrorMessage(loadError));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void load();
  }, [load, refreshToken]);

  const highSeverity = useMemo(
    () =>
      (stats?.alerts_by_severity.high || 0) +
      (stats?.alerts_by_severity.critical || 0),
    [stats]
  );

  if (loading || error || !stats) {
    return (
      <PageFeedback loading={loading} error={error} onRetry={() => void load()} />
    );
  }

  return (
    <div className="page-stack">
      <section className="metrics-grid" aria-label="Security summary">
        <MetricCard
          label="Total events"
          value={stats.total_events}
          detail="Normalized SSH records"
          tone="neutral"
        />
        <MetricCard
          label="Total alerts"
          value={stats.total_alerts}
          detail="Rule-generated findings"
          tone="alert"
        />
        <MetricCard
          label="High-severity alerts"
          value={highSeverity}
          detail="High and critical priority"
          tone="critical"
        />
        <MetricCard
          label="Failed logins"
          value={stats.failed_vs_successful_logins.failed}
          detail="Rejected authentication attempts"
          tone="warning"
        />
        <MetricCard
          label="Unassigned alerts"
          value={stats.unassigned_alerts}
          detail="Open queue without an owner"
          tone="warning"
        />
        <MetricCard
          label="Successful logins"
          value={stats.failed_vs_successful_logins.successful}
          detail="Accepted password events"
          tone="success"
        />
      </section>

      <section className="dashboard-grid">
        <article className="panel chart-panel">
          <div className="section-heading">
            <div>
              <span className="page-eyebrow">Risk distribution</span>
              <h2>Alerts by severity</h2>
            </div>
            <span className="panel-count">{stats.total_alerts} total</span>
          </div>
          <BarGroup values={stats.alerts_by_severity} colorMode="severity" />
        </article>

        <article className="panel chart-panel">
          <div className="section-heading">
            <div>
              <span className="page-eyebrow">Detection coverage</span>
              <h2>Alerts by rule type</h2>
            </div>
          </div>
          <BarGroup values={stats.alerts_by_type} colorMode="type" />
        </article>

        <article className="panel chart-panel">
          <div className="section-heading">
            <div>
              <span className="page-eyebrow">Analyst workflow</span>
              <h2>Alerts by status</h2>
            </div>
          </div>
          <BarGroup values={stats.alerts_by_status} colorMode="type" />
        </article>

        <article className="panel active-sources">
          <div className="section-heading">
            <div>
              <span className="page-eyebrow">Authentication volume</span>
              <h2>Most active source IPs</h2>
            </div>
          </div>
          {stats.most_active_source_ips.length ? (
            <ol>
              {stats.most_active_source_ips.map((source, index) => (
                <li key={source.source_ip}>
                  <span className="source-rank">{index + 1}</span>
                  <div>
                    <strong className="mono">{source.source_ip}</strong>
                    <span>{source.event_count} events</span>
                  </div>
                  <span className="source-volume">
                    {Math.round(
                      (source.event_count /
                        stats.most_active_source_ips[0].event_count) *
                        100
                    )}
                    %
                  </span>
                </li>
              ))}
            </ol>
          ) : (
            <p className="chart-empty">No source activity recorded.</p>
          )}
        </article>
      </section>

      <section className="panel recent-alerts">
        <div className="section-heading">
          <div>
            <span className="page-eyebrow">Investigation queue</span>
            <h2>Recent alerts</h2>
          </div>
          <button
            className="text-button"
            type="button"
            onClick={() => onNavigate("alerts")}
          >
            View all alerts
          </button>
        </div>
        {recentAlerts.length ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Finding</th>
                  <th>Source IP</th>
                  <th>Events</th>
                  <th>Status</th>
                  <th>Assigned</th>
                  <th>Window end</th>
                </tr>
              </thead>
              <tbody>
                {recentAlerts.map((alert) => (
                  <tr key={alert.id}>
                    <td>
                      <SeverityBadge severity={alert.severity} />
                    </td>
                    <td>
                      <strong>{formatLabel(alert.alert_type)}</strong>
                    </td>
                    <td className="mono">{alert.source_ip}</td>
                    <td>{alert.event_count}</td>
                    <td>{formatLabel(alert.status)}</td>
                    <td>{alert.assigned_to || "Unassigned"}</td>
                    <td>{formatDate(alert.window_end)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : (
          <PageFeedback
            empty
            emptyTitle="No alerts detected"
            emptyMessage="Run detections after ingesting authentication events."
          />
        )}
      </section>
    </div>
  );
}
