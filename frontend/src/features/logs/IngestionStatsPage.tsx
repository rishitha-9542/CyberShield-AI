import React, { useEffect, useState } from "react";
import { fetchIngestionStats } from "../../api/logs";
import type { IngestionStats } from "../../types/logs";

export const IngestionStatsPage: React.FC = () => {
  const [stats, setStats] = useState<IngestionStats | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchIngestionStats()
      .then((res) => {
        if (res.success && res.data) setStats(res.data);
      })
      .catch(() => setError("Failed to load ingestion statistics."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="text-sm text-slate-400">Loading ingestion statistics...</p>;
  if (error) return <p className="text-sm text-red-300">{error}</p>;
  if (!stats) return null;

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-semibold text-white">Ingestion Statistics</h2>
        <p className="text-sm text-slate-400">
          Telemetry volume, parser health, and severity distribution.
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Normalized Events</p>
          <p className="mt-2 text-2xl font-bold text-white">{stats.total_events}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Ingestion Batches</p>
          <p className="mt-2 text-2xl font-bold text-soc-accent">{stats.total_batches}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Active Sources</p>
          <p className="mt-2 text-2xl font-bold text-soc-low">{stats.active_sources}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Parsing Errors</p>
          <p className="mt-2 text-2xl font-bold text-soc-high">{stats.total_parsing_errors}</p>
        </div>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Events by Severity</h3>
          <div className="space-y-2 text-sm">
            {Object.entries(stats.by_severity).map(([k, v]) => (
              <div key={k} className="flex justify-between text-slate-300">
                <span className="uppercase text-xs">{k}</span>
                <span className="font-semibold text-white">{v}</span>
              </div>
            ))}
          </div>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Events by Category</h3>
          <div className="space-y-2 text-sm">
            {Object.entries(stats.by_category).map(([k, v]) => (
              <div key={k} className="flex justify-between text-slate-300">
                <span>{k}</span>
                <span className="font-semibold text-white">{v}</span>
              </div>
            ))}
          </div>
        </div>
      </div>
    </div>
  );
};
