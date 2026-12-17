import React, { useEffect, useState } from "react";
import { Bar, BarChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import { fetchSocOverview } from "../../api/soc";
import type { SocOperationsOverview } from "../../types/soc";

export const SocOperationsPage: React.FC = () => {
  const [data, setData] = useState<SocOperationsOverview | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchSocOverview()
      .then((res) => {
        if (res.success && res.data) setData(res.data);
      })
      .catch(() => setError("Failed to load SOC operations overview."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="text-sm text-slate-400">Loading SOC operations...</p>;
  if (error) return <p className="text-sm text-red-300">{error}</p>;
  if (!data) return null;

  const statusChart = Object.entries(data.incidents_by_status).map(([name, count]) => ({
    name,
    count,
  }));

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">SOC Operations Center</h2>
        <p className="text-sm text-slate-400">
          Active incidents, investigations, cases, SLA breaches, and analyst activity.
        </p>
      </header>

      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Open Incidents</p>
          <p className="mt-2 text-2xl font-bold text-white">{data.open_incidents}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Critical / High</p>
          <p className="mt-2 text-2xl font-bold text-soc-critical">
            {data.critical_high_incidents}
          </p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Active Investigations</p>
          <p className="mt-2 text-2xl font-bold text-soc-accent">{data.active_investigations}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Open Cases</p>
          <p className="mt-2 text-2xl font-bold text-white">{data.open_cases}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">SLA Breaches</p>
          <p className="mt-2 text-2xl font-bold text-soc-high">{data.sla_breaches}</p>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Incidents by Status</h3>
          {statusChart.length === 0 ? (
            <p className="text-xs text-slate-400">No incidents recorded yet.</p>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={statusChart}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                  <XAxis dataKey="name" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip />
                  <Bar dataKey="count" fill="#38bdf8" />
                </BarChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Recent Analyst Activity</h3>
          {data.recent_activity.length === 0 ? (
            <p className="text-xs text-slate-400">No recent analyst activity.</p>
          ) : (
            <div className="space-y-2 text-xs">
              {data.recent_activity.map((act) => (
                <div
                  key={act.id}
                  className="flex justify-between border-b border-soc-border/60 pb-2 text-slate-300"
                >
                  <span>
                    <strong className="text-soc-accent">{act.activity_type}</strong> on Incident #
                    {act.incident_id} ({act.actor_email || "system"})
                  </span>
                  <span className="text-slate-500">{act.created_at}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>
    </div>
  );
};
