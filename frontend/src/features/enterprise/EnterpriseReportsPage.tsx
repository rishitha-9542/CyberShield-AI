import React, { useEffect, useState } from "react";
import {
  EnterpriseReportItem,
  fetchEnterpriseReports,
  generateEnterpriseReport,
} from "../../api/enterprise";
import { apiClient } from "../../api/client";
import { useAuth } from "../../context/AuthContext";

export const EnterpriseReportsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [reports, setReports] = useState<EnterpriseReportItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [reportType, setReportType] = useState("security_posture");
  const [title, setTitle] = useState("");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchEnterpriseReports();
      setReports(res.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load enterprise reports");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleGenerate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await generateEnterpriseReport({
        report_type: reportType,
        title: title || undefined,
      });
      setTitle("");
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Report generation failed");
    }
  };

  const downloadExport = async (reportId: number, format: "csv" | "pdf") => {
    const res = await apiClient.get(`/reports/${reportId}/export?format=${format}`, {
      responseType: "blob",
    });
    const url = window.URL.createObjectURL(new Blob([res.data]));
    const link = document.createElement("a");
    link.href = url;
    link.setAttribute("download", `report-${reportId}.${format}`);
    document.body.appendChild(link);
    link.click();
    link.remove();
  };

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Enterprise Reports & Analytics</h2>
        <p className="text-sm text-slate-400">
          Database-backed executive and technical reports with CSV and PDF export
        </p>
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {hasPermission("reports:write") && (
        <form onSubmit={handleGenerate} className="p-4 rounded-xl bg-soc-panel border border-soc-border flex flex-wrap gap-3">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Report title (optional)"
            className="flex-1 min-w-[200px] px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <select
            value={reportType}
            onChange={(e) => setReportType(e.target.value)}
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          >
            <option value="security_posture">Security Posture</option>
            <option value="vulnerability">Vulnerability</option>
            <option value="asset_risk">Asset Risk</option>
            <option value="remediation">Remediation</option>
            <option value="compliance">Compliance</option>
            <option value="incident_alert">Incident & Alert Trends</option>
            <option value="threat_intel">Threat Intelligence</option>
            <option value="ml_anomaly">ML Anomalies</option>
          </select>
          <button type="submit" className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm">
            Generate Report
          </button>
        </form>
      )}

      <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
        {loading ? (
          <p className="p-6 text-slate-400">Loading reports...</p>
        ) : reports.length === 0 ? (
          <p className="p-6 text-slate-400">No reports generated yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="p-3">Title</th>
                <th className="p-3">Type</th>
                <th className="p-3">Generated At</th>
                <th className="p-3">Exports</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {reports.map((r) => (
                <tr key={r.id} className="hover:bg-slate-800/40">
                  <td className="p-3 text-white font-medium">{r.title}</td>
                  <td className="p-3 text-xs uppercase text-sky-400">{r.report_type}</td>
                  <td className="p-3 text-slate-400">{r.generated_at}</td>
                  <td className="p-3 flex gap-2">
                    <button
                      onClick={() => downloadExport(r.id, "csv")}
                      className="px-2 py-1 rounded bg-slate-800 text-sky-400 text-xs"
                    >
                      CSV
                    </button>
                    <button
                      onClick={() => downloadExport(r.id, "pdf")}
                      className="px-2 py-1 rounded bg-slate-800 text-emerald-400 text-xs"
                    >
                      PDF
                    </button>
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
