import React, { useEffect, useState } from "react";
import {
  exportSecurityEventsApi,
  fetchSecurityEventDetail,
  fetchSecurityEvents,
} from "../../api/logs";
import type { SecurityEventItem } from "../../types/logs";

export const LogExplorerPage: React.FC = () => {
  const [events, setEvents] = useState<SecurityEventItem[]>([]);
  const [selected, setSelected] = useState<SecurityEventItem | null>(null);
  const [severity, setSeverity] = useState("");
  const [query, setQuery] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadEvents = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchSecurityEvents({
        severity: severity || undefined,
        q: query || undefined,
      });
      if (res.success && res.data) setEvents(res.data.events);
    } catch {
      setError("Failed to query normalized security events.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadEvents();
  }, []);

  const handleSelect = async (id: number) => {
    const res = await fetchSecurityEventDetail(id);
    if (res.success && res.data) setSelected(res.data.event);
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportSecurityEventsApi({
        format,
        severity: severity || undefined,
        q: query || undefined,
      });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `security-events.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export security events as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-semibold text-white">Normalized Log Explorer</h2>
        <p className="text-sm text-slate-400">
          Search and inspect Common Security Event Schema records across authorized sources.
        </p>
      </div>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          loadEvents();
        }}
        className="flex flex-wrap gap-3"
      >
        <input
          type="text"
          placeholder="Search action, host, or raw payload..."
          value={query}
          onChange={(e) => setQuery(e.target.value)}
          className="flex-1 min-w-[220px] rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-white"
        />
        <select
          value={severity}
          onChange={(e) => setSeverity(e.target.value)}
          aria-label="Severity Filter"
          className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-white"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <button
          type="submit"
          className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300"
        >
          Filter
        </button>
        <button
          type="button"
          onClick={() => handleExport("csv")}
          className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-slate-200 hover:text-white"
        >
          Export CSV
        </button>
        <button
          type="button"
          onClick={() => handleExport("json")}
          className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-slate-200 hover:text-white"
        >
          Export JSON
        </button>
      </form>

      {error && (
        <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading normalized events...</p>
        ) : events.length === 0 ? (
          <p className="text-sm text-slate-400">No security events match your filter.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Timestamp (UTC)</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">Category / Action</th>
                <th className="py-2 pr-4">Host</th>
                <th className="py-2 pr-4">Source IP</th>
                <th className="py-2">User</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {events.map((ev) => (
                <tr
                  key={ev.id}
                  onClick={() => handleSelect(ev.id)}
                  className="cursor-pointer hover:bg-slate-800/60"
                >
                  <td className="py-2 pr-4 text-xs font-mono text-slate-300">
                    {ev.event_timestamp}
                  </td>
                  <td className="py-2 pr-4 uppercase text-xs font-semibold text-soc-accent">
                    {ev.severity}
                  </td>
                  <td className="py-2 pr-4 text-white">
                    {ev.event_category} / {ev.event_action}
                  </td>
                  <td className="py-2 pr-4 text-slate-300">{ev.hostname ?? "—"}</td>
                  <td className="py-2 pr-4 font-mono text-xs text-slate-300">
                    {ev.source_ip ?? "—"}
                  </td>
                  <td className="py-2 text-slate-300">{ev.username ?? "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3">
          <div className="flex justify-between items-center">
            <h3 className="text-lg font-semibold text-white">
              Event Details ({selected.event_uuid})
            </h3>
            <span className="text-xs text-slate-400">
              Parser: {selected.parser_name} v{selected.parser_version}
            </span>
          </div>
          <pre className="rounded bg-soc-bg p-3 text-xs text-slate-300 overflow-x-auto">
            {JSON.stringify(selected, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
