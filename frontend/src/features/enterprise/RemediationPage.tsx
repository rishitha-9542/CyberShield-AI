import React, { useEffect, useState } from "react";
import {
  createRemediationTask,
  exportRemediationTasksApi,
  fetchRemediationTasks,
  RemediationTaskItem,
  verifyRemediationTask,
} from "../../api/enterprise";
import { useAuth } from "../../context/AuthContext";

export const RemediationPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [tasks, setTasks] = useState<RemediationTaskItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [title, setTitle] = useState("");
  const [asset, setAsset] = useState("");
  const [evidenceMap, setEvidenceMap] = useState<Record<number, string>>({});

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchRemediationTasks();
      setTasks(res.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load remediation tasks");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    try {
      await createRemediationTask({
        title,
        asset_identifier: asset || null,
        priority: "high",
      });
      setTitle("");
      setAsset("");
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to create remediation task");
    }
  };

  const handleVerify = async (taskId: number) => {
    const evidence = evidenceMap[taskId] || "";
    try {
      await verifyRemediationTask(taskId, evidence);
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Verification failed");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportRemediationTasksApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `remediation-tasks.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export remediation tasks as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Remediation Workflows</h2>
          <p className="text-sm text-slate-400">
            Track remediation ownership, overdue tasks, and evidence-backed closure verification
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-sm hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-sm hover:text-white"
          >
            Export JSON
          </button>
        </div>
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {hasPermission("remediation:write") && (
        <form onSubmit={handleCreate} className="p-4 rounded-xl bg-soc-panel border border-soc-border grid grid-cols-1 md:grid-cols-3 gap-3">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Remediation task title"
            required
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <input
            value={asset}
            onChange={(e) => setAsset(e.target.value)}
            placeholder="Target asset identifier (optional)"
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <button type="submit" className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm">
            Create Task
          </button>
        </form>
      )}

      <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
        {loading ? (
          <p className="p-6 text-slate-400">Loading remediation tasks...</p>
        ) : tasks.length === 0 ? (
          <p className="p-6 text-slate-400">No remediation tasks found.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Title</th>
                <th className="p-3">Asset</th>
                <th className="p-3">Priority</th>
                <th className="p-3">Status</th>
                <th className="p-3">Overdue</th>
                {hasPermission("remediation:approve") && <th className="p-3">Verify Closure</th>}
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {tasks.map((t) => (
                <tr key={t.id} className="hover:bg-slate-800/40">
                  <td className="p-3 text-white font-medium">{t.title}</td>
                  <td className="p-3 font-mono text-slate-300">{t.asset_identifier || "—"}</td>
                  <td className="p-3 uppercase text-xs">{t.priority}</td>
                  <td className="p-3">{t.status}</td>
                  <td className="p-3">{t.is_overdue ? <span className="text-rose-400">Yes</span> : "No"}</td>
                  {hasPermission("remediation:approve") && (
                    <td className="p-3">
                      {t.status !== "verified_closed" ? (
                        <div className="flex gap-2">
                          <input
                            value={evidenceMap[t.id] || ""}
                            onChange={(e) =>
                              setEvidenceMap((prev) => ({ ...prev, [t.id]: e.target.value }))
                            }
                            placeholder="Verification evidence..."
                            className="px-2 py-1 rounded bg-slate-900 border border-soc-border text-xs text-white"
                          />
                          <button
                            onClick={() => handleVerify(t.id)}
                            className="px-2 py-1 rounded bg-emerald-500 text-slate-950 font-semibold text-xs"
                          >
                            Verify
                          </button>
                        </div>
                      ) : (
                        <span className="text-emerald-400 text-xs">Verified</span>
                      )}
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
