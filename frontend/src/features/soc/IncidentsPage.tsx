import React, { useEffect, useState } from "react";
import {
  addIncidentNoteApi,
  createIncidentApi,
  exportIncidentsApi,
  fetchIncidents,
  updateIncidentStatusApi,
} from "../../api/soc";
import { useAuth } from "../../context/AuthContext";
import type { SecurityIncident } from "../../types/soc";

const STATUS_OPTIONS = [
  "new",
  "triage",
  "investigating",
  "containment",
  "eradication",
  "recovery",
  "resolved",
  "closed",
  "reopened",
];

export const IncidentsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("incidents:write");

  const [incidents, setIncidents] = useState<SecurityIncident[]>([]);
  const [selected, setSelected] = useState<SecurityIncident | null>(null);
  const [title, setTitle] = useState("");
  const [severity, setSeverity] = useState("high");
  const [priority, setPriority] = useState("p2");
  const [description, setDescription] = useState("");
  const [noteInput, setNoteInput] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchIncidents();
      if (res.success && res.data) setIncidents(res.data.incidents);
    } catch {
      setError("Failed to load security incidents.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await createIncidentApi({ title, severity, priority, description });
      if (res.success) {
        setTitle("");
        setDescription("");
        await load();
      } else {
        setError(res.error?.message || "Failed to create incident.");
      }
    } catch {
      setError("Failed to create incident.");
    }
  };

  const handleStatus = async (id: number, status: string) => {
    const res = await updateIncidentStatusApi(id, status);
    if (res.success && res.data) setSelected(res.data.incident);
    await load();
  };

  const handleNote = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected || !noteInput.trim()) return;
    await addIncidentNoteApi(selected.id, noteInput);
    setNoteInput("");
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportIncidentsApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `security-incidents.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export incidents as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Security Incident Management</h2>
          <p className="text-sm text-slate-400">
            Track incident lifecycle from triage through containment, recovery, and closure.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export JSON
          </button>
        </div>
      </header>

      {error && (
        <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {canWrite && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3"
        >
          <h3 className="text-sm font-semibold text-white">Create Incident</h3>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              placeholder="Incident title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="md:col-span-2 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              aria-label="Incident Severity"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
            <select
              value={priority}
              onChange={(e) => setPriority(e.target.value)}
              aria-label="Incident Priority"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="p1">P1</option>
              <option value="p2">P2</option>
              <option value="p3">P3</option>
              <option value="p4">P4</option>
            </select>
          </div>
          <div className="flex gap-3">
            <input
              type="text"
              placeholder="Description & documented evidence"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950"
            >
              Create Incident
            </button>
          </div>
        </form>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading incidents...</p>
        ) : incidents.length === 0 ? (
          <p className="text-sm text-slate-400">No security incidents recorded.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Ref</th>
                <th className="py-2 pr-4">Title</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">Priority</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Duration</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {incidents.map((inc) => (
                <tr
                  key={inc.id}
                  onClick={() => setSelected(inc)}
                  className="cursor-pointer hover:bg-slate-800/60"
                >
                  <td className="py-2 pr-4 font-mono text-xs text-soc-accent">
                    {inc.incident_ref}
                  </td>
                  <td className="py-2 pr-4 text-white font-medium">{inc.title}</td>
                  <td className="py-2 pr-4 uppercase text-xs font-bold text-soc-high">
                    {inc.severity}
                  </td>
                  <td className="py-2 pr-4 uppercase text-xs">{inc.priority}</td>
                  <td className="py-2 pr-4 text-slate-300">{inc.status}</td>
                  <td className="py-2 text-xs text-slate-400">{inc.duration_minutes}m</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-6 space-y-4">
          <div className="flex flex-wrap justify-between gap-4">
            <div>
              <h3 className="text-lg font-semibold text-white">
                {selected.incident_ref} — {selected.title}
              </h3>
              <p className="text-xs text-slate-400">{selected.description}</p>
            </div>
            {canWrite && (
              <select
                value={selected.status}
                onChange={(e) => handleStatus(selected.id, e.target.value)}
                aria-label="Transition Incident Status"
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-1.5 text-xs text-white"
              >
                {STATUS_OPTIONS.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            )}
          </div>
          {canWrite && (
            <form onSubmit={handleNote} className="flex gap-2">
              <input
                type="text"
                placeholder="Add timeline note..."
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
        </div>
      )}
    </div>
  );
};
