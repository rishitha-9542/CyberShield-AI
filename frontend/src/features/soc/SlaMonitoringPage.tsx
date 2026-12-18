import React, { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { exportSlaTrackingApi, fetchSlaOverview, fetchSlaTracking } from "../../api/soc";
import type { SlaOverviewData, SlaTrackingItem } from "../../types/soc";

export const SlaMonitoringPage: React.FC = () => {
  const [overview, setOverview] = useState<SlaOverviewData | null>(null);
  const [tracking, setTracking] = useState<SlaTrackingItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([fetchSlaOverview(), fetchSlaTracking()])
      .then(([oRes, tRes]) => {
        if (oRes.success && oRes.data) setOverview(oRes.data);
        if (tRes.success && tRes.data) setTracking(tRes.data.tracking);
      })
      .catch(() => setError("Failed to load SLA monitoring data."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="text-sm text-slate-400">Loading SLA tracking...</p>;
  if (error) return <p className="text-sm text-red-300">{error}</p>;

  const chartData = overview
    ? [
        { name: "Compliant", count: overview.compliant_count },
        { name: "Breached", count: overview.breached_count },
      ]
    : [];

  const handleExport = async (format: "csv" | "json") => {
    try {
      const blob = await exportSlaTrackingApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `sla-tracking.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export SLA tracking as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">SLA & Escalation Monitoring</h2>
          <p className="text-sm text-slate-400">
            Elapsed-time SLA tracking for incidents and cases (wall-clock elapsed time).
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

      {overview && (
        <section className="grid grid-cols-1 md:grid-cols-4 gap-4">
          <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
            <p className="text-xs uppercase text-slate-400">Total Tracked</p>
            <p className="mt-2 text-2xl font-bold text-white">{overview.total_tracked}</p>
          </div>
          <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
            <p className="text-xs uppercase text-slate-400">Active</p>
            <p className="mt-2 text-2xl font-bold text-soc-accent">{overview.active_tracked}</p>
          </div>
          <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
            <p className="text-xs uppercase text-slate-400">Breached</p>
            <p className="mt-2 text-2xl font-bold text-soc-critical">{overview.breached_count}</p>
          </div>
          <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
            <p className="text-xs uppercase text-slate-400">Compliance Rate</p>
            <p className="mt-2 text-2xl font-bold text-soc-low">
              {overview.compliance_rate_percent}%
            </p>
          </div>
        </section>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <h3 className="text-sm font-semibold text-white mb-3">SLA Compliance Overview</h3>
        <div className="h-48">
          <ResponsiveContainer width="100%" height="100%">
            <BarChart data={chartData}>
              <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
              <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
              <YAxis stroke="#94a3b8" fontSize={12} />
              <Tooltip />
              <Bar dataKey="count" fill="#38bdf8" />
            </BarChart>
          </ResponsiveContainer>
        </div>
      </div>

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Tracked SLA Records</h3>
        {tracking.length === 0 ? (
          <p className="text-sm text-slate-400">No SLA records tracked yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Resource</th>
                <th className="py-2 pr-4">Priority</th>
                <th className="py-2 pr-4">Resolution Due</th>
                <th className="py-2">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {tracking.map((t) => (
                <tr key={t.id}>
                  <td className="py-2 pr-4 text-white">
                    {t.resource_type} #{t.resource_id}
                  </td>
                  <td className="py-2 pr-4 uppercase text-xs">{t.priority}</td>
                  <td className="py-2 pr-4 text-xs text-slate-400">{t.resolution_due_at}</td>
                  <td className="py-2 text-xs">
                    {t.is_overdue || t.is_resolution_breached ? (
                      <span className="text-soc-critical font-semibold">Breached / Overdue</span>
                    ) : (
                      <span className="text-soc-low">On Track</span>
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
