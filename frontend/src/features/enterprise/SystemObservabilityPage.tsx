import React, { useEffect, useState } from "react";
import {
  fetchBackgroundTaskRuns,
  fetchObservabilityMetrics,
  ObservabilityMetrics,
  TaskRunItem,
} from "../../api/observability";

export const SystemObservabilityPage: React.FC = () => {
  const [metrics, setMetrics] = useState<ObservabilityMetrics | null>(null);
  const [runs, setRuns] = useState<TaskRunItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [mRes, rRes] = await Promise.all([
        fetchObservabilityMetrics(),
        fetchBackgroundTaskRuns().catch(() => ({ items: [] })),
      ]);
      setMetrics(mRes);
      setRuns(rRes.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load system observability metrics");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) {
    return <div className="p-6 text-slate-300">Loading System Observability...</div>;
  }

  if (error) {
    return (
      <div className="p-6 space-y-3">
        <p className="text-red-400">{error}</p>
        <button
          onClick={load}
          className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm"
        >
          Retry
        </button>
      </div>
    );
  }

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">System Observability &amp; Worker Health</h2>
          <p className="text-sm text-slate-400">
            Live API latency, database/Redis health, Celery worker status, and background task runs
          </p>
        </div>
        <button
          onClick={load}
          className="px-3 py-1.5 rounded bg-slate-800 text-sky-400 text-sm hover:bg-slate-700"
        >
          Refresh
        </button>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">API Latency (Avg / P95)</p>
          <p className="text-2xl font-bold text-white mt-1">
            {metrics?.api.avg_latency_ms ?? 0}ms / {metrics?.api.p95_latency_ms ?? 0}ms
          </p>
          <p className="text-xs text-slate-400 mt-1">
            {metrics?.api.requests_total ?? 0} requests ({metrics?.api.errors_5xx_total ?? 0} 5xx)
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Database &amp; Redis</p>
          <p className="text-lg font-bold text-emerald-400 mt-1">
            DB: {metrics?.database.status} | Redis: {metrics?.redis.status}
          </p>
          <p className="text-xs text-slate-400 mt-1">
            DB Latency: {metrics?.database.latency_ms ?? 0}ms
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Celery Workers &amp; Beat</p>
          <p className="text-2xl font-bold text-white mt-1">
            {metrics?.workers.workers_responding ?? 0} online
          </p>
          <p className="text-xs text-amber-400 mt-1">
            Dead-Letter: {metrics?.workers.task_runs.dead_letter ?? 0} | Retrying:{" "}
            {metrics?.workers.task_runs.retrying ?? 0}
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Ingestion &amp; ML Throughput</p>
          <p className="text-2xl font-bold text-white mt-1">
            {metrics?.ingestion.total_events ?? 0} events
          </p>
          <p className="text-xs text-slate-400 mt-1">
            {metrics?.ml.anomaly_evaluations ?? 0} ML evaluations
          </p>
        </div>
      </div>

      <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
        <h3 className="text-sm font-semibold text-white mb-2">Configured Celery Beat Schedules</h3>
        <div className="flex flex-wrap gap-2">
          {(metrics?.workers.beat_schedule || []).map((name) => (
            <span
              key={name}
              className="px-3 py-1 rounded bg-slate-900 border border-soc-border text-xs font-mono text-sky-400"
            >
              {name}
            </span>
          ))}
        </div>
      </div>

      <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
        <div className="p-4 border-b border-soc-border">
          <h3 className="font-semibold text-white">Recent Background Task Runs</h3>
        </div>
        {runs.length === 0 ? (
          <p className="p-6 text-sm text-slate-400">No background task runs recorded yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Task</th>
                <th className="p-3">Status</th>
                <th className="p-3">Attempts</th>
                <th className="p-3">Idempotency Key</th>
                <th className="p-3">Completed</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {runs.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/40">
                  <td className="p-3 font-mono text-sky-400">{r.task_name}</td>
                  <td className="p-3 uppercase text-xs">{r.status}</td>
                  <td className="p-3">
                    {r.attempts} / {r.max_retries}
                  </td>
                  <td className="p-3 font-mono text-xs text-slate-300">
                    {r.idempotency_key || "—"}
                  </td>
                  <td className="p-3 text-slate-400">{r.completed_at || "—"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
