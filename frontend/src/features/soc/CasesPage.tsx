import React, { useEffect, useState } from "react";
import { createCaseApi, exportCasesApi, fetchCases, updateCaseStatusApi } from "../../api/soc";
import { useAuth } from "../../context/AuthContext";
import type { SecurityCaseItem } from "../../types/soc";

export const CasesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("cases:write");

  const [cases, setCases] = useState<SecurityCaseItem[]>([]);
  const [title, setTitle] = useState("");
  const [description, setDescription] = useState("");
  const [severity, setSeverity] = useState("medium");
  const [priority, setPriority] = useState("p3");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchCases();
      if (res.success && res.data) setCases(res.data.cases);
    } catch {
      setError("Failed to load security cases.");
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
      const res = await createCaseApi({ title, description, severity, priority });
      if (res.success) {
        setTitle("");
        setDescription("");
        await load();
      } else {
        setError(res.error?.message || "Failed to create case.");
      }
    } catch {
      setError("Failed to create case.");
    }
  };

  const handleClose = async (caseId: number) => {
    await updateCaseStatusApi(caseId, "closed", "Investigation completed.");
    await load();
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportCasesApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `security-cases.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export security cases as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Case Management</h2>
          <p className="text-sm text-slate-400">
            Coordinate multi-incident investigations, collaborators, and SLA deadlines.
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
          <h3 className="text-sm font-semibold text-white">Create Case</h3>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              placeholder="Case title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="md:col-span-2 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value)}
              aria-label="Case Severity"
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
              aria-label="Case Priority"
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
              placeholder="Case summary"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950"
            >
              Create Case
            </button>
          </div>
        </form>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading cases...</p>
        ) : cases.length === 0 ? (
          <p className="text-sm text-slate-400">No security cases open.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Case Ref</th>
                <th className="py-2 pr-4">Title</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Incidents</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {cases.map((c) => (
                <tr key={c.id}>
                  <td className="py-2 pr-4 font-mono text-xs text-soc-accent">{c.case_ref}</td>
                  <td className="py-2 pr-4 text-white">{c.title}</td>
                  <td className="py-2 pr-4 uppercase text-xs text-soc-high">{c.severity}</td>
                  <td className="py-2 pr-4">{c.status}</td>
                  <td className="py-2 pr-4">{c.linked_incident_ids.length}</td>
                  <td className="py-2">
                    {canWrite && c.status !== "closed" && (
                      <button
                        onClick={() => handleClose(c.id)}
                        className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                      >
                        Close
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
