import React, { useEffect, useState } from "react";
import { fetchDetectionResults } from "../../api/detection";
import type { DetectionResultItem } from "../../types/detection";

export const DetectionResultsPage: React.FC = () => {
  const [results, setResults] = useState<DetectionResultItem[]>([]);
  const [selected, setSelected] = useState<DetectionResultItem | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchDetectionResults()
      .then((res) => {
        if (res.success && res.data) setResults(res.data.results);
      })
      .catch(() => setError("Failed to load detection results."))
      .finally(() => setLoading(false));
  }, []);

  return (
    <div className="space-y-6">
      <header>
        <h2 className="text-2xl font-semibold text-white">Detection Results Explorer</h2>
        <p className="text-sm text-slate-400">
          Inspect matched rules, source events, and observed evidence.
        </p>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading detection results...</p>
        ) : results.length === 0 ? (
          <p className="text-sm text-slate-400">No detection matches recorded yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Evaluated At</th>
                <th className="py-2 pr-4">Rule</th>
                <th className="py-2 pr-4">Event ID</th>
                <th className="py-2">Source ID</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {results.map((r) => (
                <tr
                  key={r.id}
                  onClick={() => setSelected(r)}
                  className="cursor-pointer hover:bg-slate-800/60"
                >
                  <td className="py-2 pr-4 text-xs font-mono text-slate-300">{r.evaluated_at}</td>
                  <td className="py-2 pr-4 text-white">{r.rule_name || `Rule #${r.rule_id}`}</td>
                  <td className="py-2 pr-4 text-soc-accent">#{r.event_id}</td>
                  <td className="py-2 text-slate-300">#{r.source_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white">
            Evidence ({selected.result_uuid})
          </h3>
          <pre className="rounded bg-soc-bg p-3 text-xs text-slate-300 overflow-x-auto">
            {JSON.stringify(selected.evidence_json, null, 2)}
          </pre>
        </div>
      )}
    </div>
  );
};
