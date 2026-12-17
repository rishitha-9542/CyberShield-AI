import React, { useEffect, useState } from "react";
import { fetchComplianceAssessments, fetchComplianceGaps } from "../../api/enterprise";

export const ComplianceAssessmentsPage: React.FC = () => {
  const [assessments, setAssessments] = useState<any[]>([]);
  const [gaps, setGaps] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const load = async () => {
      setLoading(true);
      setError(null);
      try {
        const [aRes, gRes] = await Promise.all([
          fetchComplianceAssessments(),
          fetchComplianceGaps(),
        ]);
        setAssessments(aRes.items || []);
        setGaps(gRes.items || []);
      } catch (err: any) {
        setError(err?.response?.data?.error?.message || "Failed to load compliance assessments");
      } finally {
        setLoading(false);
      }
    };
    load();
  }, []);

  if (loading) {
    return <div className="p-6 text-slate-400">Loading assessments and gaps...</div>;
  }

  return (
    <div className="space-y-6">
      <div>
        <h2 className="text-2xl font-bold text-white">Compliance Assessments & Gaps</h2>
        <p className="text-sm text-slate-400">
          Assessment history, evidence provenance, and tracked compliance remediation gaps
        </p>
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl bg-soc-panel border border-soc-border p-4">
          <h3 className="font-semibold text-white mb-3">Recent Assessments ({assessments.length})</h3>
          {assessments.length === 0 ? (
            <p className="text-sm text-slate-400">No control assessments recorded yet.</p>
          ) : (
            <div className="space-y-3">
              {assessments.map((a) => (
                <div key={a.id} className="p-3 rounded bg-slate-900/70 border border-soc-border text-sm">
                  <div className="flex justify-between">
                    <span className="text-white font-medium">Control #{a.control_id}</span>
                    <span className="text-xs uppercase text-sky-400">{a.status}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">
                    Type: {a.verification_type} | Evidence items: {a.evidence?.length ?? 0}
                  </p>
                  {a.notes && <p className="text-xs text-slate-300 mt-1">{a.notes}</p>}
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl bg-soc-panel border border-soc-border p-4">
          <h3 className="font-semibold text-white mb-3">Compliance Gaps ({gaps.length})</h3>
          {gaps.length === 0 ? (
            <p className="text-sm text-slate-400">No compliance gaps logged.</p>
          ) : (
            <div className="space-y-3">
              {gaps.map((g) => (
                <div key={g.id} className="p-3 rounded bg-slate-900/70 border border-soc-border text-sm">
                  <div className="flex justify-between">
                    <span className="text-white font-medium">{g.title}</span>
                    <span className="text-xs uppercase text-amber-400">{g.severity}</span>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">Status: {g.status}</p>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
