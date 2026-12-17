import React, { useEffect, useState } from "react";
import { fetchLogSources, uploadLogFileApi } from "../../api/logs";
import type { IngestionBatch, LogSource } from "../../types/logs";

export const LogUploadPage: React.FC = () => {
  const [sources, setSources] = useState<LogSource[]>([]);
  const [sourceId, setSourceId] = useState<number>(0);
  const [file, setFile] = useState<File | null>(null);
  const [uploading, setUploading] = useState(false);
  const [result, setResult] = useState<IngestionBatch | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    fetchLogSources().then((res) => {
      if (res.success && res.data) {
        const active = res.data.sources.filter((s) => s.is_active);
        setSources(active);
        if (active.length > 0) setSourceId(active[0].id);
      }
    });
  }, []);

  const handleSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!sourceId || !file) {
      setError("Select an active log source and a log file.");
      return;
    }
    setError(null);
    setResult(null);
    setUploading(true);
    try {
      const res = await uploadLogFileApi(sourceId, file);
      if (res.success && res.data) {
        setResult(res.data.batch);
      } else {
        setError(res.error?.message || "Upload failed");
      }
    } catch {
      setError("Failed to upload log file.");
    } finally {
      setUploading(false);
    }
  };

  return (
    <div className="max-w-xl space-y-6">
      <div>
        <h2 className="text-2xl font-semibold text-white">Upload Security Logs</h2>
        <p className="text-sm text-slate-400">
          Submit authorized .json, .jsonl, .log, or .txt files for asynchronous normalization.
        </p>
      </div>

      {error && (
        <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {result && (
        <div className="rounded-lg border border-soc-low/50 bg-soc-low/10 p-4 text-sm text-green-200">
          Batch <strong>{result.batch_uuid}</strong> status: <strong>{result.status}</strong> —{" "}
          {result.parsed_records} parsed, {result.duplicate_records} duplicates,{" "}
          {result.failed_records} failed.
        </div>
      )}

      <form
        onSubmit={handleSubmit}
        className="rounded-xl border border-soc-border bg-soc-panel p-6 space-y-4"
      >
        <div>
          <label htmlFor="upload-source" className="block text-xs text-slate-300 mb-1">
            Authorized Log Source
          </label>
          <select
            id="upload-source"
            value={sourceId}
            onChange={(e) => setSourceId(Number(e.target.value))}
            className="w-full rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
          >
            {sources.length === 0 && <option value={0}>No active sources available</option>}
            {sources.map((s) => (
              <option key={s.id} value={s.id}>
                {s.name} ({s.parser_type})
              </option>
            ))}
          </select>
        </div>

        <div>
          <label htmlFor="upload-file" className="block text-xs text-slate-300 mb-1">
            Log File
          </label>
          <input
            id="upload-file"
            type="file"
            accept=".json,.jsonl,.log,.txt"
            onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            className="w-full text-sm text-slate-300"
          />
        </div>

        <button
          type="submit"
          disabled={uploading || sources.length === 0}
          className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300 disabled:opacity-50"
        >
          {uploading ? "Uploading..." : "Upload & Process"}
        </button>
      </form>
    </div>
  );
};
