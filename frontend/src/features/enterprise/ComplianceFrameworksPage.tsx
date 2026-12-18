import React, { useEffect, useState } from "react";
import {
  assessComplianceControl,
  ComplianceFrameworkScore,
  exportComplianceControlsApi,
  fetchComplianceFrameworks,
  fetchFrameworkControls,
} from "../../api/enterprise";
import { useAuth } from "../../context/AuthContext";

export const ComplianceFrameworksPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [frameworks, setFrameworks] = useState<ComplianceFrameworkScore[]>([]);
  const [selectedControls, setSelectedControls] = useState<any[]>([]);
  const [selectedFwName, setSelectedFwName] = useState<string>("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchComplianceFrameworks();
      const items = res.items || [];
      setFrameworks(items);
      if (items.length > 0 && !selectedFwName) {
        const ctrlRes = await fetchFrameworkControls(items[0].framework_id);
        setSelectedControls(ctrlRes.controls || []);
        setSelectedFwName(items[0].name);
      }
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load compliance frameworks");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const selectFramework = async (fw: ComplianceFrameworkScore) => {
    const ctrlRes = await fetchFrameworkControls(fw.framework_id);
    setSelectedControls(ctrlRes.controls || []);
    setSelectedFwName(fw.name);
  };

  const quickAssess = async (controlId: number, status: string) => {
    try {
      await assessComplianceControl(controlId, {
        status,
        verification_type: "configured_attestation",
        notes: "Assessed via SOC Compliance Console",
      });
      await load();
      const activeFw = frameworks.find((f) => f.name === selectedFwName);
      if (activeFw) {
        const ctrlRes = await fetchFrameworkControls(activeFw.framework_id);
        setSelectedControls(ctrlRes.controls || []);
      }
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Assessment failed");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    const activeFw = frameworks.find((f) => f.name === selectedFwName) || frameworks[0];
    if (!activeFw) return;
    setError(null);
    try {
      const blob = await exportComplianceControlsApi(activeFw.framework_id, format);
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `compliance-${activeFw.framework_id}.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export compliance controls as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Compliance Frameworks</h2>
          <p className="text-sm text-slate-400">
            ISO/IEC 27001, NIST CSF, and CIS Controls readiness tracking (internal assessment only; not formal certification)
          </p>
        </div>
        {frameworks.length > 0 && (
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
        )}
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {loading ? (
        <p className="text-slate-400">Loading compliance frameworks...</p>
      ) : (
        <>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            {frameworks.map((fw) => (
              <button
                key={fw.framework_id}
                onClick={() => selectFramework(fw)}
                className="text-left p-4 rounded-xl bg-soc-panel border border-soc-border hover:border-soc-accent transition"
              >
                <div className="flex justify-between items-center">
                  <span className="font-semibold text-white">{fw.name}</span>
                  <span className="text-xs px-2 py-0.5 rounded bg-slate-800 text-sky-400">
                    v{fw.version}
                  </span>
                </div>
                <p className="text-2xl font-bold text-sky-400 mt-2">
                  {fw.readiness_score_percent}%
                </p>
                <p className="text-xs text-slate-400 mt-1">
                  Configured: {fw.configured_controls_count} | Auto-Verified:{" "}
                  {fw.automated_verified_controls_count} | Open Gaps: {fw.open_gaps_count}
                </p>
              </button>
            ))}
          </div>

          <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
            <div className="p-4 border-b border-soc-border">
              <h3 className="font-semibold text-white">{selectedFwName} Controls</h3>
            </div>
            <table className="w-full text-left text-sm">
              <thead className="border-b border-soc-border text-slate-400">
                <tr>
                  <th className="p-3">Code</th>
                  <th className="p-3">Title</th>
                  <th className="p-3">Domain</th>
                  <th className="p-3">Mode</th>
                  <th className="p-3">Status</th>
                  {hasPermission("compliance:write") && <th className="p-3">Assess</th>}
                </tr>
              </thead>
              <tbody className="divide-y divide-soc-border">
                {selectedControls.map((c) => (
                  <tr key={c.id} className="hover:bg-slate-800/40">
                    <td className="p-3 font-mono text-sky-400">{c.control_code}</td>
                    <td className="p-3 text-white">{c.title}</td>
                    <td className="p-3 text-slate-300">{c.domain}</td>
                    <td className="p-3 text-xs">{c.verification_mode}</td>
                    <td className="p-3 text-xs uppercase">{c.status}</td>
                    {hasPermission("compliance:write") && (
                      <td className="p-3 flex gap-2">
                        <button
                          onClick={() => quickAssess(c.id, "implemented")}
                          className="px-2 py-1 rounded bg-emerald-600 text-white text-xs"
                        >
                          Implemented
                        </button>
                        <button
                          onClick={() => quickAssess(c.id, "partially_implemented")}
                          className="px-2 py-1 rounded bg-amber-600 text-white text-xs"
                        >
                          Partial
                        </button>
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </>
      )}
    </div>
  );
};
