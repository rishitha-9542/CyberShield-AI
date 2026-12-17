import React, { useEffect, useState } from "react";
import { Area, AreaChart, CartesianGrid, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  fetchAIProviders,
  fetchAnomalyTrends,
  fetchCorrelationGroups,
  fetchThreatIocs,
} from "../../api/intelligence";

export const AIDashboardPage: React.FC = () => {
  const [totalEval, setTotalEval] = useState(0);
  const [totalAnom, setTotalAnom] = useState(0);
  const [trends, setTrends] = useState<Array<{ hour: string; total: number; anomalies: number }>>([]);
  const [iocCount, setIocCount] = useState(0);
  const [corrCount, setCorrCount] = useState(0);
  const [providerName, setProviderName] = useState("—");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([
      fetchAnomalyTrends(),
      fetchThreatIocs(),
      fetchCorrelationGroups(),
      fetchAIProviders(),
    ])
      .then(([tRes, iRes, cRes, pRes]) => {
        if (tRes.success && tRes.data) {
          setTotalEval(tRes.data.total_evaluated);
          setTotalAnom(tRes.data.total_anomalies);
          setTrends(tRes.data.trends);
        }
        if (iRes.success && iRes.data) setIocCount(iRes.data.iocs.length);
        if (cRes.success && cRes.data) setCorrCount(cRes.data.groups.length);
        if (pRes.success && pRes.data && pRes.data.providers.length > 0) {
          setProviderName(pRes.data.providers[0].name);
        }
      })
      .catch(() => setError("Failed to load AI Intelligence overview."))
      .finally(() => setLoading(false));
  }, []);

  if (loading) return <p className="text-sm text-slate-400">Loading AI Intelligence...</p>;
  if (error) return <p className="text-sm text-red-300">{error}</p>;

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">AI Intelligence & Threat Overview</h2>
        <p className="text-sm text-slate-400">
          ML anomaly detection, threat intelligence IOCs, cross-source correlation, and grounded AI.
        </p>
      </header>

      <section className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">ML Events Evaluated</p>
          <p className="mt-2 text-2xl font-bold text-white">{totalEval}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Flagged Anomalies</p>
          <p className="mt-2 text-2xl font-bold text-soc-high">{totalAnom}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Active IOCs</p>
          <p className="mt-2 text-2xl font-bold text-soc-accent">{iocCount}</p>
        </div>
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <p className="text-xs uppercase text-slate-400">Correlation Groups</p>
          <p className="mt-2 text-2xl font-bold text-white">{corrCount}</p>
        </div>
      </section>

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <div className="flex justify-between items-center mb-3">
          <h3 className="text-sm font-semibold text-white">ML Anomaly Detection Trend</h3>
          <span className="text-xs text-slate-400">Active AI Provider: {providerName}</span>
        </div>
        {trends.length === 0 ? (
          <p className="text-xs text-slate-400">No ML inference runs recorded yet.</p>
        ) : (
          <div className="h-56">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={trends}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1f2937" />
                <XAxis dataKey="hour" stroke="#94a3b8" fontSize={11} />
                <YAxis stroke="#94a3b8" fontSize={11} />
                <Tooltip />
                <Area type="monotone" dataKey="anomalies" stroke="#f97316" fill="#ea580c" />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
};
