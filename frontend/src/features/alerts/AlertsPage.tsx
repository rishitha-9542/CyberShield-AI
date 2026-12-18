import React, { useEffect, useState } from "react";
import {
  addAlertNoteApi,
  bulkUpdateAlertStatusApi,
  exportAlertsApi,
  fetchAlertDetail,
  fetchAlerts,
  updateAlertStatusApi,
} from "../../api/detection";
import { useAuth } from "../../context/AuthContext";
import type {
  AlertHistoryItem,
  AlertItem,
  AlertNoteItem,
  AlertStatus,
} from "../../types/detection";

export const AlertsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canTriage = hasPermission("alerts:triage");

  const [alerts, setAlerts] = useState<AlertItem[]>([]);
  const [selected, setSelected] = useState<AlertItem | null>(null);
  const [notes, setNotes] = useState<AlertNoteItem[]>([]);
  const [history, setHistory] = useState<AlertHistoryItem[]>([]);
  const [statusFilter, setStatusFilter] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [selectedIds, setSelectedIds] = useState<number[]>([]);
  const [bulkStatus, setBulkStatus] = useState<AlertStatus>("acknowledged");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadAlerts = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAlerts({
        status: statusFilter || undefined,
        severity: severityFilter || undefined,
      });
      if (res.success && res.data) setAlerts(res.data.alerts);
    } catch {
      setError("Failed to load security alerts.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadAlerts();
  }, []);

  const openDetail = async (alertId: number) => {
    const res = await fetchAlertDetail(alertId);
    if (res.success && res.data) {
      setSelected(res.data.alert);
      setNotes(res.data.notes);
      setHistory(res.data.history);
    }
  };

  const handleStatusChange = async (alertId: number, newStatus: AlertStatus) => {
    await updateAlertStatusApi(alertId, newStatus);
    await loadAlerts();
    await openDetail(alertId);
  };

  const handleAddNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteInput.trim()) return;
    await addAlertNoteApi(selected.id, noteInput);
    setNoteInput("");
    await openDetail(selected.id);
  };

  const toggleSelectAlert = (id: number) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((x) => x !== id) : [...prev, id]
    );
  };

  const handleBulkTriage = async () => {
    if (selectedIds.length === 0) return;
    try {
      await bulkUpdateAlertStatusApi(selectedIds, bulkStatus);
      setSelectedIds([]);
      await loadAlerts();
    } catch {
      setError("Failed to apply bulk alert status transition.");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportAlertsApi({
        format,
        severity: severityFilter || undefined,
        status: statusFilter || undefined,
      });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `security-alerts.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export alerts as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Security Alerts & Investigation</h2>
        <p className="text-sm text-slate-400">
          Triage deduplicated alerts, inspect risk explanations, and record investigation notes.
        </p>
      </header>

      <form
        onSubmit={(e) => {
          e.preventDefault();
          loadAlerts();
        }}
        className="flex flex-wrap gap-3"
      >
        <select
          value={severityFilter}
          onChange={(e) => setSeverityFilter(e.target.value)}
          aria-label="Alert Severity Filter"
          className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-white"
        >
          <option value="">All Severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
          <option value="info">Info</option>
        </select>
        <select
          value={statusFilter}
          onChange={(e) => setStatusFilter(e.target.value)}
          aria-label="Alert Status Filter"
          className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-sm text-white"
        >
          <option value="">All Statuses</option>
          <option value="new">New</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
          <option value="false_positive">False Positive</option>
        </select>
        <button
          type="submit"
          className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300"
        >
          Apply Filters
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

      {canTriage && selectedIds.length > 0 && (
        <div className="flex flex-wrap items-center gap-3 rounded-xl border border-soc-accent/40 bg-soc-panel p-3 text-xs">
          <span className="font-semibold text-white">
            {selectedIds.length} alert(s) selected
          </span>
          <select
            value={bulkStatus}
            onChange={(e) => setBulkStatus(e.target.value as AlertStatus)}
            aria-label="Bulk Alert Status"
            className="rounded-lg border border-soc-border bg-soc-bg px-3 py-1.5 text-white"
          >
            <option value="acknowledged">Acknowledged</option>
            <option value="investigating">Investigating</option>
            <option value="resolved">Resolved</option>
            <option value="false_positive">False Positive</option>
          </select>
          <button
            type="button"
            onClick={handleBulkTriage}
            className="rounded-lg bg-soc-accent px-3 py-1.5 font-semibold text-slate-950"
          >
            Apply Bulk Triage
          </button>
        </div>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading alerts...</p>
        ) : alerts.length === 0 ? (
          <p className="text-sm text-slate-400">No security alerts found.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                {canTriage && <th className="py-2 pr-3">Select</th>}
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">Title</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Risk Score</th>
                <th className="py-2 pr-4">Hits</th>
                <th className="py-2">Last Seen</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {alerts.map((a) => (
                <tr
                  key={a.id}
                  onClick={() => openDetail(a.id)}
                  className="cursor-pointer hover:bg-slate-800/60"
                >
                  {canTriage && (
                    <td className="py-2 pr-3" onClick={(e) => e.stopPropagation()}>
                      <input
                        type="checkbox"
                        aria-label={`Select alert ${a.id}`}
                        checked={selectedIds.includes(a.id)}
                        onChange={() => toggleSelectAlert(a.id)}
                      />
                    </td>
                  )}
                  <td className="py-2 pr-4 uppercase text-xs font-bold text-soc-high">
                    {a.severity}
                  </td>
                  <td className="py-2 pr-4 text-white font-medium">{a.title}</td>
                  <td className="py-2 pr-4 text-soc-accent">{a.status}</td>
                  <td className="py-2 pr-4">{a.risk_score ?? "—"}</td>
                  <td className="py-2 pr-4">{a.hit_count}</td>
                  <td className="py-2 text-xs text-slate-400">{a.last_seen_at}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-6 space-y-4">
          <div className="flex flex-wrap justify-between items-start gap-4">
            <div>
              <h3 className="text-lg font-semibold text-white">{selected.title}</h3>
              <p className="text-xs text-slate-400">{selected.description}</p>
            </div>
            {canTriage && (
              <div className="flex flex-wrap gap-2">
                {(["acknowledged", "investigating", "resolved", "false_positive"] as AlertStatus[]).map(
                  (st) => (
                    <button
                      key={st}
                      onClick={() => handleStatusChange(selected.id, st)}
                      className="rounded border border-soc-border px-2.5 py-1 text-xs hover:bg-slate-800"
                    >
                      Mark {st}
                    </button>
                  )
                )}
              </div>
            )}
          </div>

          {selected.risk_explanation && (
            <div className="rounded-lg border border-soc-border bg-soc-bg p-3 text-xs text-slate-300">
              <strong className="text-soc-accent">Risk Assessment:</strong>{" "}
              {selected.risk_explanation}
            </div>
          )}

          {canTriage && (
            <form onSubmit={handleAddNote} className="flex gap-2">
              <input
                type="text"
                placeholder="Add analyst investigation note..."
                value={noteInput}
                onChange={(e) => setNoteInput(e.target.value)}
                className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950"
              >
                Add Note
              </button>
            </form>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <h4 className="font-semibold text-white mb-2">Analyst Notes ({notes.length})</h4>
              <div className="space-y-2">
                {notes.map((n) => (
                  <div key={n.id} className="rounded bg-soc-bg p-2 border border-soc-border">
                    <div className="text-slate-400">{n.author_email}</div>
                    <div className="text-slate-200 mt-1">{n.content}</div>
                  </div>
                ))}
              </div>
            </div>
            <div>
              <h4 className="font-semibold text-white mb-2">Alert History ({history.length})</h4>
              <div className="space-y-1 text-slate-300">
                {history.map((h) => (
                  <div key={h.id} className="border-b border-soc-border/50 pb-1">
                    <span className="text-soc-accent">{h.action}</span>{" "}
                    {h.to_status ? `→ ${h.to_status}` : ""} ({h.actor_email || "system"})
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
