"use client";

import { useCallback, useEffect, useState, type FormEvent } from "react";

type AuditEvent = {
  id: string;
  organization_id: string | null;
  actor_type: string;
  action: string;
  resource_type: string;
  resource_id: string;
  created_at: string;
};

const PAGE_SIZE = 25;

function formatAction(action: string) {
  return action.replaceAll(".", " · ").replaceAll("_", " ");
}

export function ActivityFeed() {
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [organizationId, setOrganizationId] = useState("");
  const [action, setAction] = useState("");
  const [appliedOrganizationId, setAppliedOrganizationId] = useState("");
  const [appliedAction, setAppliedAction] = useState("");
  const [offset, setOffset] = useState(0);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");
  const [hasNext, setHasNext] = useState(false);

  const loadEvents = useCallback(async (nextOffset: number) => {
    setLoading(true);
    setError("");
    const params = new URLSearchParams({ limit: String(PAGE_SIZE + 1), offset: String(nextOffset) });
    if (appliedOrganizationId) params.set("organization_id", appliedOrganizationId);
    if (appliedAction) params.set("action", appliedAction);
    try {
      const response = await fetch(`/api/dashboard/audit-events?${params.toString()}`, {
        cache: "no-store",
        headers: { Accept: "application/json" },
      });
      const data: unknown = await response.json();
      if (!response.ok) {
        const message =
          typeof data === "object" && data !== null && "error" in data && typeof data.error === "string"
            ? data.error
            : "Could not load activity.";
        throw new Error(message);
      }
      if (!Array.isArray(data)) throw new Error("The activity response was invalid.");
      const page = data.slice(0, PAGE_SIZE) as AuditEvent[];
      setEvents(page);
      setHasNext(data.length > PAGE_SIZE);
      setOffset(nextOffset);
    } catch (cause) {
      setEvents([]);
      setHasNext(false);
      setError(cause instanceof Error ? cause.message : "Could not load activity.");
    } finally {
      setLoading(false);
    }
  }, [appliedOrganizationId, appliedAction]);

  useEffect(() => {
    void loadEvents(0);
  }, [loadEvents]);

  function applyFilters(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    setAppliedOrganizationId(organizationId.trim());
    setAppliedAction(action);
    setOffset(0);
  }

  return (
    <div className="activity-manager">
      <div className="welcome-row">
        <div>
          <div className="eyebrow">SECURITY AND OPERATIONS</div>
          <h1>Activity log</h1>
          <p className="welcome-copy">Review administrative changes across your DataShield workspace.</p>
        </div>
        <button className="secondary-button" type="button" onClick={() => void loadEvents(offset)} disabled={loading}>
          Refresh activity
        </button>
      </div>

      <section className="panel-card activity-filter-card">
        <div className="panel-title">
          <div><h2>Filter activity</h2><p>Only safe event metadata is shown. Event details are intentionally excluded.</p></div>
        </div>
        <form className="activity-filters" onSubmit={applyFilters}>
          <label>
            Organization ID
            <input
              value={organizationId}
              onChange={(event) => setOrganizationId(event.target.value)}
              placeholder="Filter by organization UUID"
              maxLength={36}
            />
          </label>
          <label>
            Event type
            <select value={action} onChange={(event) => setAction(event.target.value)}>
              <option value="">All event types</option>
              <option value="organization.created">Organization created</option>
              <option value="api_key.created">API key created</option>
              <option value="api_key.revoked">API key revoked</option>
            </select>
          </label>
          <button className="primary-button" type="submit" disabled={loading}>Apply filters</button>
        </form>
        {error && <div className="manager-alert error" role="alert">{error}</div>}
      </section>

      <section className="panel-card activity-list-card">
        <div className="panel-title">
          <div><h2>Recent events</h2><p>Newest events appear first.</p></div>
          <span className="step-count">{loading ? "LOADING" : `${events.length} EVENTS`}</span>
        </div>
        {loading ? (
          <div className="manager-empty" role="status">Loading activity…</div>
        ) : error ? (
          <div className="manager-empty">Activity could not be loaded. Check the connection and try again.</div>
        ) : events.length === 0 ? (
          <div className="manager-empty">No audit events match these filters yet.</div>
        ) : (
          <div className="activity-list">
            {events.map((event) => (
              <article className="activity-row" key={event.id}>
                <span className="activity-marker" aria-hidden="true" />
                <div className="activity-main">
                  <strong>{formatAction(event.action)}</strong>
                  <p>{event.resource_type.replaceAll("_", " ")} · {event.resource_id}</p>
                  <small>{event.organization_id ? `Organization ${event.organization_id}` : "Workspace-level event"} · {event.actor_type.replaceAll("_", " ")}</small>
                </div>
                <time dateTime={event.created_at}>{new Date(event.created_at).toLocaleString()}</time>
              </article>
            ))}
          </div>
        )}
        <div className="activity-pagination">
          <button className="secondary-button" type="button" onClick={() => void loadEvents(Math.max(0, offset - PAGE_SIZE))} disabled={loading || offset === 0}>Previous</button>
          <span>Page {Math.floor(offset / PAGE_SIZE) + 1}</span>
          <button className="secondary-button" type="button" onClick={() => void loadEvents(offset + PAGE_SIZE)} disabled={loading || !hasNext}>Next</button>
        </div>
      </section>
      <p className="manager-footnote">Audit records are operational metadata, not a complete security monitoring system. Configure retention, alerting, and protected backups before production use.</p>
    </div>
  );
}
