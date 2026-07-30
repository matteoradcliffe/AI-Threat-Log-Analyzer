import { useEffect, useState } from "react";
import { getAuditEvents, getErrorMessage } from "../services/api";
import type { AuditEvent } from "../types";
import { formatDate, formatLabel } from "../utils/format";

export function AuditLogPage() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [actor, setActor] = useState("");
  const [action, setAction] = useState("");
  const [outcome, setOutcome] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function load() {
    try {
      setError(null);
      setEvents(await getAuditEvents({ actor, action, outcome, limit: 200 }));
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    }
  }

  useEffect(() => {
    void load();
  }, []);

  return (
    <section className="page-section" aria-labelledby="audit-title">
      <div className="page-intro">
        <div>
          <p className="page-eyebrow">Administration</p>
          <h2 id="audit-title">Audit log</h2>
          <p>Security-relevant actions without passwords, tokens, or uploaded content.</p>
        </div>
      </div>
      {error && <div className="inline-error" role="alert">{error}</div>}
      <form
        className="filter-panel"
        onSubmit={(event) => {
          event.preventDefault();
          void load();
        }}
      >
        <label>
          <span>Actor</span>
          <input value={actor} onChange={(event) => setActor(event.target.value)} />
        </label>
        <label>
          <span>Action</span>
          <input value={action} onChange={(event) => setAction(event.target.value)} />
        </label>
        <label>
          <span>Outcome</span>
          <select value={outcome} onChange={(event) => setOutcome(event.target.value)}>
            <option value="">All outcomes</option>
            <option value="success">Success</option>
            <option value="failure">Failure</option>
          </select>
        </label>
        <button className="secondary-button" type="submit">Apply filters</button>
      </form>
      <div className="table-card">
        <div className="table-scroll">
          <table>
            <thead>
              <tr>
                <th>Timestamp</th><th>Actor</th><th>Action</th><th>Target</th>
                <th>Outcome</th><th>Source IP</th><th>Metadata</th>
              </tr>
            </thead>
            <tbody>
              {events.map((event) => (
                <tr key={event.id}>
                  <td>{formatDate(event.created_at)}</td>
                  <td>{event.actor_username}</td>
                  <td>{formatLabel(event.action)}</td>
                  <td>{event.target_type}{event.target_id ? ` #${event.target_id}` : ""}</td>
                  <td>{formatLabel(event.outcome)}</td>
                  <td className="mono">{event.ip_address}</td>
                  <td><code>{JSON.stringify(event.metadata)}</code></td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        {!events.length && <p className="table-empty">No audit events found.</p>}
      </div>
    </section>
  );
}
