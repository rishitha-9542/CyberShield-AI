import React, { useCallback, useEffect, useState } from "react";
import { ScrollText, Search } from "lucide-react";
import { AuditLogEntry, exportAuditLogsApi, fetchAuditLogs } from "../../api/audit";

export const AuditLogsPage: React.FC = () => {
  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [page, setPage] = useState(1);
  const [total, setTotal] = useState(0);
  const [eventTypeInput, setEventTypeInput] = useState("");
  const [activeEventType, setActiveEventType] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const perPage = 25;

  const loadLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAuditLogs({
        page,
        per_page: perPage,
        event_type: activeEventType || undefined,
      });
      setLogs(res.logs);
      setTotal(res.meta.total);
    } catch {
      setError("Failed to load security audit logs.");
    } finally {
      setLoading(false);
    }
  }, [page, activeEventType]);

  useEffect(() => {
    loadLogs();
  }, [loadLogs]);

  const handleFilterSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    setPage(1);
    setActiveEventType(eventTypeInput.trim());
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportAuditLogsApi({
        format,
        event_type: activeEventType || undefined,
      });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `audit-logs.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export audit logs as ${format.toUpperCase()}.`);
    }
  };

  const totalPages = Math.max(1, Math.ceil(total / perPage));

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <ScrollText className="w-6 h-6 text-soc-accent" />
            Security Audit Log Explorer
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Immutable trail of authentication, RBAC, detection, and SOC analyst actions.
          </p>
        </div>

        <form onSubmit={handleFilterSubmit} className="flex items-center gap-2">
          <div className="relative">
            <Search className="w-4 h-4 text-slate-500 absolute left-3 top-2.5" />
            <input
              value={eventTypeInput}
              onChange={(e) => setEventTypeInput(e.target.value)}
              placeholder="Filter event_type..."
              className="pl-9 pr-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white w-56"
            />
          </div>
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-soc-accent text-slate-950 font-semibold text-sm"
          >
            Filter
          </button>
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 text-slate-200 text-sm hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 text-slate-200 text-sm hover:text-white"
          >
            Export JSON
          </button>
        </form>
      </div>

      {error && (
        <div className="p-4 rounded-xl bg-red-950/40 border border-red-800 text-red-200 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button
            type="button"
            onClick={loadLogs}
            className="px-3 py-1 rounded bg-red-900/60 hover:bg-red-800 text-xs"
          >
            Retry
          </button>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-slate-400 text-sm">Loading audit logs...</div>
      ) : logs.length === 0 ? (
        <div className="p-8 text-center text-slate-500 text-sm bg-slate-900/50 border border-slate-800 rounded-xl">
          No audit log entries match the current filter.
        </div>
      ) : (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Timestamp</th>
                <th className="px-4 py-3">Event Type</th>
                <th className="px-4 py-3">Outcome</th>
                <th className="px-4 py-3">Actor</th>
                <th className="px-4 py-3">Resource</th>
                <th className="px-4 py-3">Details</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-300">
              {logs.map((entry) => (
                <tr key={entry.id} className="hover:bg-slate-800/30">
                  <td className="px-4 py-3 whitespace-nowrap font-mono text-slate-400">
                    {entry.created_at ?? "-"}
                  </td>
                  <td className="px-4 py-3 font-mono text-soc-accent">{entry.event_type}</td>
                  <td className="px-4 py-3">
                    <span
                      className={`px-2 py-0.5 rounded uppercase font-semibold ${
                        entry.outcome === "success"
                          ? "bg-emerald-950 text-emerald-300"
                          : "bg-red-950 text-red-300"
                      }`}
                    >
                      {entry.outcome}
                    </span>
                  </td>
                  <td className="px-4 py-3">
                    <div>{entry.actor_email ?? "system"}</div>
                    {entry.actor_ip && (
                      <div className="text-slate-500 font-mono">{entry.actor_ip}</div>
                    )}
                  </td>
                  <td className="px-4 py-3 font-mono">
                    {entry.resource_type ? `${entry.resource_type}#${entry.resource_id ?? ""}` : "-"}
                  </td>
                  <td className="px-4 py-3 font-mono text-slate-400 max-w-xs truncate">
                    {JSON.stringify(entry.details)}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}

      <div className="flex items-center justify-between text-xs text-slate-400">
        <span>
          Page {page} of {totalPages} ({total} total events)
        </span>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            className="px-3 py-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
          >
            Previous
          </button>
          <button
            type="button"
            disabled={page >= totalPages}
            onClick={() => setPage((p) => p + 1)}
            className="px-3 py-1.5 rounded bg-slate-800 disabled:opacity-40 text-white"
          >
            Next
          </button>
        </div>
      </div>
    </div>
  );
};
