import React, { useEffect, useState } from "react";
import { fetchRiskAssessments } from "../../api/detection";
import type { RiskAssessmentItem } from "../../types/detection";

export const RiskOverviewPage: React.FC = () => {
  const [items, setItems] = useState<RiskAssessmentItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchRiskAssessments()
      .then((res) => {
        if (res.success && res.data) setItems(res.data.assessments);
      })
      .catch(() => setError("Failed to load risk assessments."))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Risk Overview & Scoring</h2>
        <p className="text-sm text-slate-400">
          Transparent triage risk scores combining severity, confidence, asset importance, and
          evidence. Scores are prioritization indicators, not proof of compromise.
        </p>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading risk assessments...</p>
        ) : items.length === 0 ? (
          <p className="text-sm text-slate-400">No risk assessments recorded yet.</p>
        ) : (
          <div className="space-y-3">
            {items.map((r) => (
              <div
                key={r.id}
                className="rounded-lg border border-soc-border bg-soc-bg p-4 space-y-1"
              >
                <div className="flex justify-between items-center">
                  <span className="text-sm font-semibold text-white">
                    Alert #{r.alert_id} — Score: {r.score}/100 ({r.risk_level.toUpperCase()})
                  </span>
                  <span className="text-xs text-slate-400">{r.assessed_at}</span>
                </div>
                <p className="text-xs text-slate-300">{r.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
