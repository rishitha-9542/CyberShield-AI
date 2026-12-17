import React, { useEffect, useState } from "react";
import { fetchCorrelationGroups, runCorrelationApi } from "../../api/intelligence";
import type { CorrelationGroupItem } from "../../types/intelligence";

export const CorrelationExplorerPage: React.FC = () => {
  const [groups, setGroups] = useState<CorrelationGroupItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchCorrelationGroups();
      if (res.success && res.data) setGroups(res.data.groups);
    } catch {
      setError("Failed to load correlation groups.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleRun = async () => {
    await runCorrelationApi();
    await load();
  };

  return (
    <div className="space-y-6">
      <header className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-semibold text-white">Event Correlation Explorer</h2>
          <p className="text-sm text-slate-400">
            Cross-source event correlation enriched with Threat Intel IOCs and ML anomaly scores.
          </p>
        </div>
        <button
          onClick={handleRun}
          className="rounded-lg bg-soc-accent px-3 py-2 text-xs font-semibold text-slate-950"
        >
          Run Correlation
        </button>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading correlation groups...</p>
        ) : groups.length === 0 ? (
          <p className="text-sm text-slate-400">No cross-source correlation groups found.</p>
        ) : (
          <div className="space-y-3">
            {groups.map((g) => (
              <div key={g.id} className="rounded-lg border border-soc-border bg-soc-bg p-4 space-y-1">
                <div className="flex justify-between text-sm">
                  <span className="font-semibold text-white">
                    {g.entity_field} = {g.entity_value} (Sources: {g.source_ids.join(", ")})
                  </span>
                  <span className="text-soc-high font-bold">
                    Enriched Risk: {g.enriched_risk_score}/100
                  </span>
                </div>
                <p className="text-xs text-slate-300">{g.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
