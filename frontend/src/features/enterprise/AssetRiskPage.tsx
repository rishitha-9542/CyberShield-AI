import React, { useEffect, useState } from "react";
import {
  AssetRiskItem,
  calculateAssetRisk,
  exportAssetRiskApi,
  fetchAssetRiskProfiles,
} from "../../api/enterprise";
import { useAuth } from "../../context/AuthContext";

export const AssetRiskPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [profiles, setProfiles] = useState<AssetRiskItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [assetId, setAssetId] = useState("");
  const [criticality, setCriticality] = useState("high");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchAssetRiskProfiles();
      setProfiles(res.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load asset risk profiles");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCalculate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!assetId.trim()) return;
    try {
      await calculateAssetRisk({ asset_identifier: assetId, criticality });
      setAssetId("");
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to calculate asset risk");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportAssetRiskApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `asset-risk.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export asset risk profiles as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Asset Risk Management</h2>
          <p className="text-sm text-slate-400">
            Composite asset risk scores combining vulnerabilities, alerts, incidents, ML anomalies, and IOCs
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-xs font-semibold hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-xs font-semibold hover:text-white"
          >
            Export JSON
          </button>
        </div>
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {hasPermission("remediation:write") && (
        <form onSubmit={handleCalculate} className="p-4 rounded-xl bg-soc-panel border border-soc-border flex flex-wrap gap-3">
          <input
            value={assetId}
            onChange={(e) => setAssetId(e.target.value)}
            placeholder="Asset hostname or IP (e.g. web-prod-01)"
            required
            className="flex-1 min-w-[200px] px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <select
            value={criticality}
            onChange={(e) => setCriticality(e.target.value)}
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>
          <button type="submit" className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm">
            Calculate Asset Risk
          </button>
        </form>
      )}

      <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
        {loading ? (
          <p className="p-6 text-slate-400">Loading asset risk profiles...</p>
        ) : profiles.length === 0 ? (
          <p className="p-6 text-slate-400">No asset risk profiles calculated yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Asset</th>
                <th className="p-3">Criticality</th>
                <th className="p-3">Risk Score</th>
                <th className="p-3">Level</th>
                <th className="p-3">Vulns</th>
                <th className="p-3">Alerts</th>
                <th className="p-3">TI Matches</th>
                <th className="p-3">ML Anomalies</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {profiles.map((p) => (
                <tr key={p.id} className="hover:bg-slate-800/40">
                  <td className="p-3 font-mono text-sky-400">{p.asset_identifier}</td>
                  <td className="p-3 uppercase text-xs">{p.criticality}</td>
                  <td className="p-3 font-bold text-white">{p.risk_score}</td>
                  <td className="p-3 uppercase text-xs">{p.risk_level}</td>
                  <td className="p-3">{p.open_vulnerabilities_count}</td>
                  <td className="p-3">{p.open_alerts_count}</td>
                  <td className="p-3">{p.ti_match_count}</td>
                  <td className="p-3">{p.ml_anomaly_count}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
