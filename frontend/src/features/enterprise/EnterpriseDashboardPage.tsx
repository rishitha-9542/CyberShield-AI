import React, { useEffect, useState } from "react";
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
} from "recharts";
import { fetchEnterpriseDashboard } from "../../api/enterprise";

export const EnterpriseDashboardPage: React.FC = () => {
  const [data, setData] = useState<any>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchEnterpriseDashboard();
      setData(res);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load enterprise dashboard");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  if (loading) {
    return <div className="p-6 text-slate-300">Loading Enterprise Dashboard...</div>;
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

  const frameworks = data?.compliance?.frameworks || [];

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Enterprise Operations Dashboard</h2>
        <p className="text-sm text-slate-400">
          Live posture across vulnerabilities, remediation, asset risk, compliance, and integrations
        </p>
      </div>

      <div className="grid grid-cols-1 md:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Open Vulnerabilities</p>
          <p className="text-2xl font-bold text-white mt-1">{data?.vulnerabilities?.open ?? 0}</p>
          <p className="text-xs text-amber-400 mt-1">
            {data?.vulnerabilities?.critical_high ?? 0} Critical / High
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Overdue Remediations</p>
          <p className="text-2xl font-bold text-white mt-1">{data?.remediation?.overdue_tasks ?? 0}</p>
          <p className="text-xs text-slate-400 mt-1">
            {data?.remediation?.verified_closed ?? 0} Verified Closed
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Avg Asset Risk Score</p>
          <p className="text-2xl font-bold text-white mt-1">
            {data?.asset_risk?.average_risk_score ?? 0}
          </p>
          <p className="text-xs text-rose-400 mt-1">
            {data?.asset_risk?.high_critical_assets ?? 0} High / Critical Assets
          </p>
        </div>
        <div className="p-4 rounded-xl bg-soc-panel border border-soc-border">
          <p className="text-xs text-slate-400">Healthy Integrations</p>
          <p className="text-2xl font-bold text-white mt-1">
            {data?.integrations?.healthy ?? 0} / {data?.integrations?.total ?? 0}
          </p>
          <p className="text-xs text-slate-400 mt-1">
            {data?.reporting?.total_reports ?? 0} Generated Reports
          </p>
        </div>
      </div>

      <div className="p-5 rounded-xl bg-soc-panel border border-soc-border">
        <h3 className="text-base font-semibold text-white mb-4">
          Compliance Readiness Overview (%)
        </h3>
        {frameworks.length === 0 ? (
          <p className="text-sm text-slate-400">No compliance frameworks seeded yet.</p>
        ) : (
          <div className="h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={frameworks}>
                <XAxis dataKey="name" stroke="#94a3b8" fontSize={12} />
                <YAxis domain={[0, 100]} stroke="#94a3b8" fontSize={12} />
                <Tooltip />
                <Bar dataKey="readiness_score_percent" fill="#38bdf8" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        )}
      </div>
    </div>
  );
};
