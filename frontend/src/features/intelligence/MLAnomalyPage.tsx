import React, { useEffect, useState } from "react";
import {
  exportMlAnomaliesApi,
  fetchAnomalies,
  fetchMLModels,
  inferMLModelApi,
  trainMLModelApi,
} from "../../api/intelligence";
import { useAuth } from "../../context/AuthContext";
import type { AnomalyResultItem, MLModelItem } from "../../types/intelligence";

export const MLAnomalyPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("ml:write");

  const [models, setModels] = useState<MLModelItem[]>([]);
  const [anomalies, setAnomalies] = useState<AnomalyResultItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [mRes, aRes] = await Promise.all([fetchMLModels(), fetchAnomalies()]);
      if (mRes.success && mRes.data) setModels(mRes.data.models);
      if (aRes.success && aRes.data) setAnomalies(aRes.data.anomalies);
    } catch {
      setError("Failed to load ML anomaly detection data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleTrain = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      await trainMLModelApi(0.05);
      setStatusMsg("IsolationForest training completed.");
      await load();
    } catch {
      setError("Training requires at least 10 normalized security events.");
    }
  };

  const handleInfer = async () => {
    setError(null);
    setStatusMsg(null);
    try {
      await inferMLModelApi();
      setStatusMsg("Anomaly inference completed.");
      await load();
    } catch {
      setError("Inference failed. Ensure a trained model version is active.");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportMlAnomaliesApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `ml-anomalies.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export ML anomalies as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">ML Anomaly Detection</h2>
          <p className="text-sm text-slate-400">
            Scikit-learn IsolationForest scoring with explainable feature deviations.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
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
          {canWrite && (
            <>
              <button
                onClick={handleTrain}
                className="rounded-lg bg-soc-accent px-3 py-2 text-xs font-semibold text-slate-950"
              >
                Train Model
              </button>
              <button
                onClick={handleInfer}
                className="rounded-lg border border-soc-border px-3 py-2 text-xs text-white hover:bg-slate-800"
              >
                Run Inference
              </button>
            </>
          )}
        </div>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}
      {statusMsg && <p className="text-sm text-green-300">{statusMsg}</p>}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Registered Models</h3>
        {loading ? (
          <p className="text-sm text-slate-400">Loading ML models...</p>
        ) : (
          <div className="space-y-2 text-xs">
            {models.map((m) => (
              <div key={m.id} className="rounded bg-soc-bg p-3 border border-soc-border">
                <div className="text-white font-semibold">
                  {m.name} ({m.algorithm}) — Threshold: {m.anomaly_threshold}
                </div>
                <div className="text-slate-400 mt-1">
                  Trained Versions: {m.versions.length}
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        <h3 className="text-sm font-semibold text-white mb-3">Anomaly Inference Results</h3>
        {anomalies.length === 0 ? (
          <p className="text-sm text-slate-400">No anomaly results evaluated yet.</p>
        ) : (
          <div className="space-y-2 text-xs">
            {anomalies.map((a) => (
              <div key={a.id} className="rounded bg-soc-bg p-3 border border-soc-border">
                <div className="flex justify-between">
                  <span className={a.is_anomaly ? "text-soc-high font-bold" : "text-slate-300"}>
                    Event #{a.event_id} — Score: {a.anomaly_score} (
                    {a.is_anomaly ? "ANOMALY" : "Normal"})
                  </span>
                  <span className="text-slate-500">{a.evaluated_at}</span>
                </div>
                <p className="text-slate-400 mt-1">{a.explanation}</p>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
