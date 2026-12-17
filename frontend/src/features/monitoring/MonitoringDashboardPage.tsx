import React, { useEffect, useState } from "react";
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import { fetchMonitoringDashboard } from "../../api/detection";
import type { MonitoringDashboardData } from "../../types/detection";

export const MonitoringDashboardPage: React.FC = () => {
  const [data, setData] = useState<MonitoringDashboardData | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchMonitoringDashboard()
      .then((res) => {
        if (res.success && res.data) setData(res.data);
      })
      .catch(() => setError("Failed to load security monitoring dashboard."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="text-sm text-slate-400">Loading SOC monitoring metrics...</p>;
  if (error) return <p className="text-sm text-red-300">{error}</p>;
  if (!data) return null;

  const statusData = Object.entries(data.alert_status_distribution).map(([name, count]) => ({
    name,
    count,
  }));
  const categoryData = Object.entries(data.detection_category_breakdown).map(([name, count]) => ({
    name,
    count,
  }));

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Security Monitoring & SIEM Overview</h2>
        <p className="text-sm text-slate-400">
          Real-time event volume, rule detections, alert distribution, and source health.
        </p>
      </header>

      <section className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Total Events</p>
          <p className="mt-2 text-2xl font-bold text-white">{data.total_events}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Active Detection Rules</p>
          <p className="mt-2 text-2xl font-bold text-soc-accent">{data.active_rules}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Total Alerts</p>
          <p className="mt-2 text-2xl font-bold text-white">{data.total_alerts}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Critical & High Alerts</p>
          <p className="mt-2 text-2xl font-bold text-soc-critical">{data.critical_high_alerts}</p>
        </div>
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Event Volume Trend (24h)</h3>
          {data.event_volume_trends.length === 0 ? (
            <p className="text-xs text-slate-400">No events recorded in the last 24 hours.</p>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={data.event_volume_trends}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                  <XAxis dataKey="hour" stroke="#94a3b8" fontSize={11} />
                  <YAxis stroke="#94a3b8" fontSize={11} />
                  <Tooltip />
                  <Area type="monotone" dataKey="count" stroke="#38bdf8" fill="#0284c7" />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </div>

        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-4">Alert Status Distribution</h3>
          {statusData.length === 0 ? (
            <p className="text-xs text-slate-400">No alerts generated yet.</p>
          ) : (
            <div className="h-56">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart data={statusData}>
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
      </section>

      <section className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Detection Category Breakdown</h3>
          {categoryData.length === 0 ? (
            <p className="text-xs text-slate-400">No detection categories recorded.</p>
          ) : (
            <div className="space-y-2 text-sm">
              {categoryData.map((c) => (
                <div key={c.name} className="flex justify-between text-slate-300">
                  <span>{c.name}</span>
                  <span className="font-semibold text-white">{c.count}</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Source Health</h3>
          {data.source_health.length === 0 ? (
            <p className="text-xs text-slate-400">No authorized log sources configured.</p>
          ) : (
            <div className="space-y-2 text-xs">
              {data.source_health.map((s) => (
                <div
                  key={s.id}
                  className="flex justify-between border-b border-soc-border/60 pb-2 text-slate-300"
                >
                  <span className="text-white font-medium">{s.name}</span>
                  <span className="text-soc-accent">{s.connection_status}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </section>

      <section className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Recent Security Alerts</h3>
        {data.recent_alerts.length === 0 ? (
          <p className="text-xs text-slate-400">No recent alerts.</p>
        ) : (
          <div className="space-y-2 text-sm">
            {data.recent_alerts.map((a) => (
              <div
                key={a.id}
                className="flex justify-between items-center border-b border-soc-border/60 pb-2"
              >
                <div>
                  <span className="uppercase text-xs font-bold text-soc-high mr-2">
                    [{a.severity}]
                  </span>
                  <span className="text-white">{a.title}</span>
                </div>
                <span className="text-xs text-slate-400">
                  {a.status} • hits: {a.hit_count}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
};
