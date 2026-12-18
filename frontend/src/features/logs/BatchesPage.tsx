import React, { useEffect, useState } from "react";
import { exportBatchesApi, fetchBatchErrors, fetchBatches, retryBatchApi } from "../../api/logs";
import type { IngestionBatch, ParsingErrorItem } from "../../types/logs";

export const BatchesPage: React.FC = () => {
  const [batches, setBatches] = useState<IngestionBatch[]>([]);
  const [selectedBatchId, setSelectedBatchId] = useState<number | null>(null);
  const [errors, setErrors] = useState<ParsingErrorItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const loadBatches = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchBatches();
      if (res.success && res.data) setBatches(res.data.batches);
    } catch {
      setError("Failed to load ingestion batches.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadBatches();
  }, []);

  const inspectErrors = async (batchId: number) => {
    setSelectedBatchId(batchId);
    const res = await fetchBatchErrors(batchId);
    if (res.success && res.data) setErrors(res.data.errors);
  };

  const handleRetry = async (batchId: number) => {
    await retryBatchApi(batchId);
    await loadBatches();
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportBatchesApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `ingestion-batches.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export ingestion batches as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Ingestion Batches & Parsing Errors</h2>
          <p className="text-sm text-slate-400">
            Track batch pipeline stages, deduplication counts, and inspect malformed records.
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export JSON
          </button>
        </div>
      </div>

      {error && (
        <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading batches...</p>
        ) : batches.length === 0 ? (
          <p className="text-sm text-slate-400">No ingestion batches recorded yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Batch UUID</th>
                <th className="py-2 pr-4">Mode</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Parsed / Dup / Fail</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {batches.map((b) => (
                <tr key={b.id}>
                  <td className="py-2 pr-4 font-mono text-xs text-white">{b.batch_uuid}</td>
                  <td className="py-2 pr-4 text-slate-300">{b.ingest_mode}</td>
                  <td className="py-2 pr-4 text-soc-accent">{b.status}</td>
                  <td className="py-2 pr-4">
                    {b.parsed_records} / {b.duplicate_records} / {b.failed_records}
                  </td>
                  <td className="py-2 flex gap-2">
                    {b.failed_records > 0 && (
                      <button
                        onClick={() => inspectErrors(b.id)}
                        className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                      >
                        Inspect Errors
                      </button>
                    )}
                    <button
                      onClick={() => handleRetry(b.id)}
                      className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                    >
                      Retry
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      {selectedBatchId !== null && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3">
          <h3 className="text-lg font-semibold text-white">
            Parsing Errors — Batch #{selectedBatchId}
          </h3>
          {errors.length === 0 ? (
            <p className="text-sm text-slate-400">No parsing errors in this batch.</p>
          ) : (
            <div className="space-y-2 text-xs">
              {errors.map((err) => (
                <div
                  key={err.id}
                  className="rounded border border-soc-border bg-soc-bg p-3 space-y-1"
                >
                  <div className="text-red-300 font-semibold">
                    Record #{err.record_index} — {err.error_code}: {err.error_message}
                  </div>
                  <pre className="text-slate-400 overflow-x-auto">{err.raw_record}</pre>
                </div>
              ))}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
