import { FormEvent, useCallback, useEffect, useState } from "react";

import { PageFeedback } from "../components/PageFeedback";
import { getErrorMessage, getEvents } from "../services/api";
import type { AuthEvent, EventFilters } from "../types";
import { formatDate, formatLabel, normalizeDateTimeInput } from "../utils/format";

interface EventsPageProps {
  refreshToken: number;
}

const EMPTY_FILTERS: EventFilters = {
  ip: "",
  username: "",
  event_type: "",
  start_time: "",
  end_time: "",
  limit: 100,
};

export function EventsPage({ refreshToken }: EventsPageProps) {
  const [draftFilters, setDraftFilters] = useState<EventFilters>(EMPTY_FILTERS);
  const [filters, setFilters] = useState<EventFilters>(EMPTY_FILTERS);
  const [events, setEvents] = useState<AuthEvent[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [validationError, setValidationError] = useState("");

  const loadEvents = useCallback(async () => {
    setLoading(true);
    setError("");
    try {
      setEvents(await getEvents(filters));
    } catch (requestError) {
      setError(getErrorMessage(requestError));
    } finally {
      setLoading(false);
    }
  }, [filters]);

  useEffect(() => {
    void loadEvents();
  }, [loadEvents, refreshToken]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const limit = Number(draftFilters.limit);
    if (!Number.isInteger(limit) || limit < 1 || limit > 1000) {
      setValidationError("Limit must be a whole number between 1 and 1000.");
      return;
    }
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
      limit,
      start_time: normalizeDateTimeInput(draftFilters.start_time ?? ""),
      end_time: normalizeDateTimeInput(draftFilters.end_time ?? ""),
    });
  }

  function resetFilters() {
    setDraftFilters(EMPTY_FILTERS);
    setFilters(EMPTY_FILTERS);
    setValidationError("");
  }

  return (
    <section className="page-section" aria-labelledby="events-heading">
      <div className="section-heading">
        <div>
          <p className="page-eyebrow">Authentication telemetry</p>
          <h2 id="events-heading">Events</h2>
          <p>Search normalized SSH authentication activity stored by the analyzer.</p>
        </div>
        <span className="result-count">{events.length} shown</span>
      </div>

      <form className="filter-panel event-filters" onSubmit={applyFilters} noValidate>
        <label>
          <span>Source IP</span>
          <input
            value={draftFilters.ip}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, ip: event.target.value }))
            }
            placeholder="192.0.2.10"
          />
        </label>
        <label>
          <span>Username</span>
          <input
            value={draftFilters.username}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, username: event.target.value }))
            }
            placeholder="alice"
          />
        </label>
        <label>
          <span>Event type</span>
          <select
            value={draftFilters.event_type}
            onChange={(event) =>
              setDraftFilters((current) => ({ ...current, event_type: event.target.value }))
            }
          >
            <option value="">All event types</option>
            <option value="failed_password">Failed password</option>
            <option value="accepted_password">Accepted password</option>
          </select>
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
        <label>
          <span>Limit</span>
          <input
            type="number"
            min="1"
            max="1000"
            value={draftFilters.limit}
            onChange={(event) =>
              setDraftFilters((current) => ({
                ...current,
                limit: Number(event.target.value),
              }))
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

      {loading || error ? (
        <PageFeedback loading={loading} error={error} onRetry={() => void loadEvents()} />
      ) : events.length === 0 ? (
        <PageFeedback
          empty
          emptyTitle="No events found"
          emptyMessage="No stored authentication events match the current filters."
        />
      ) : (
        <div className="table-card">
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>ID</th>
                  <th>Timestamp</th>
                  <th>Username</th>
                  <th>Source IP</th>
                  <th>Event type</th>
                  <th>Invalid user</th>
                </tr>
              </thead>
              <tbody>
                {events.map((event) => (
                  <tr key={event.id}>
                    <td>#{event.id}</td>
                    <td>{formatDate(event.event_timestamp || event.timestamp)}</td>
                    <td className="primary-cell">{event.username || "Unknown"}</td>
                    <td className="mono">{event.ip_address}</td>
                    <td>
                      <span className={`event-badge event-${event.event_type}`}>
                        {formatLabel(event.event_type)}
                      </span>
                    </td>
                    <td>{event.is_invalid_user ? "Yes" : "No"}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
}
