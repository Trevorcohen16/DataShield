"use client";

import { useEffect, useState } from "react";
import type { UsageSummary } from "@/lib/dashboard-inputs";

function number(value: number) {
  return new Intl.NumberFormat().format(value);
}

function dateToISO(value: string, end = false) {
  if (!value) return undefined;
  return new Date(`${value}T${end ? "23:59:59.999" : "00:00:00.000"}`).toISOString();
}

export function OrganizationUsage({ organizationId }: { organizationId: string }) {
  const [usage, setUsage] = useState<UsageSummary | null>(null);
  const [startDate, setStartDate] = useState("");
  const [endDate, setEndDate] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState("");

  async function loadUsage(start = startDate, end = endDate) {
    setLoading(true);
    setError("");
    try {
      const query = new URLSearchParams();
      const startISO = dateToISO(start);
      const endISO = dateToISO(end, true);
      if (startISO) query.set("period_start", startISO);
      if (endISO) query.set("period_end", endISO);
      const suffix = query.size ? `?${query.toString()}` : "";
      const response = await fetch(
        `/api/dashboard/organizations/${organizationId}/usage${suffix}`,
        { method: "GET", cache: "no-store", credentials: "same-origin" },
      );
      const data: unknown = await response.json();
      if (!response.ok) {
        const message = typeof data === "object" && data !== null && "error" in data &&
          typeof data.error === "string" ? data.error : "Could not load usage.";
        throw new Error(message);
      }
      setUsage(data as UsageSummary);
    } catch (cause) {
      setError(cause instanceof Error ? cause.message : "Could not load usage.");
      setUsage(null);
    } finally {
      setLoading(false);
    }
  }

  useEffect(() => {
    void loadUsage("", "");
    // The organization identifier is the only lifecycle dependency.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [organizationId]);

  function applyFilters(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (startDate && endDate && startDate > endDate) {
      setError("Start date must be on or before the end date.");
      return;
    }
    void loadUsage();
  }

  return (
    <section className="panel-card manager-card usage-card" aria-labelledby="usage-heading">
      <div className="panel-title">
        <div><h2 id="usage-heading">Usage overview</h2><p>Privacy-safe aggregate activity for this organization.</p></div>
        <button className="text-button" type="button" onClick={() => void loadUsage()} disabled={loading}>Refresh usage</button>
      </div>
      <form className="usage-filters" onSubmit={applyFilters}>
        <label>From<input type="date" value={startDate} onChange={(event) => setStartDate(event.target.value)} /></label>
        <label>To<input type="date" value={endDate} onChange={(event) => setEndDate(event.target.value)} /></label>
        <button className="secondary-button" type="submit" disabled={loading}>Apply dates</button>
        <button className="text-button" type="button" disabled={loading && !startDate && !endDate} onClick={() => {
          setStartDate(""); setEndDate(""); void loadUsage("", "");
        }}>Clear</button>
      </form>
      {error && <div className="manager-alert error" role="alert">{error}</div>}
      {loading ? <div className="manager-empty">Loading usage…</div> : usage ? (
        <>
          <div className="usage-metrics">
            <article><span>Total requests</span><strong>{number(usage.total_requests)}</strong><small>Successful inspect and anonymize calls</small></article>
            <article><span>Inspected characters</span><strong>{number(usage.inspected_characters)}</strong><small>Input volume processed</small></article>
            <article><span>Average latency</span><strong>{usage.average_duration_ms.toFixed(2)} ms</strong><small>Average processing duration</small></article>
          </div>
          <div className="usage-breakdown">
            <div><span>Inspect requests</span><strong>{number(usage.inspect_requests)}</strong></div>
            <div><span>Anonymize requests</span><strong>{number(usage.anonymize_requests)}</strong></div>
          </div>
          <p className="usage-privacy-note">Only aggregate counts and performance metadata are shown. Submitted text and detected sensitive values are not included.</p>
        </>
      ) : !error ? <div className="manager-empty">No usage data is available.</div> : null}
    </section>
  );
}
