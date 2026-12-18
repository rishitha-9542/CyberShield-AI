import React, { useEffect, useState } from "react";
import {
  createLogSourceApi,
  deactivateLogSourceApi,
  exportLogSourcesApi,
  fetchLogSources,
} from "../../api/logs";
import { useAuth } from "../../context/AuthContext";
import type { LogSource, ParserType, SourceType } from "../../types/logs";

export const LogSourcesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("sources:write");

  const [sources, setSources] = useState<LogSource[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [createdKey, setCreatedKey] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [sourceType, setSourceType] = useState<SourceType>("linux_system");
  const [parserType, setParserType] = useState<ParserType>("linux_auth");
  const [description, setDescription] = useState("");

  const loadSources = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchLogSources();
      if (res.success && res.data) setSources(res.data.sources);
    } catch {
      setError("Failed to load log sources.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    loadSources();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setCreatedKey(null);
    try {
      const res = await createLogSourceApi({
        name,
        source_type: sourceType,
        parser_type: parserType,
        description,
      });
      if (res.success && res.data) {
        setCreatedKey(res.data.source.ingest_key ?? null);
        setName("");
        setDescription("");
        await loadSources();
      } else {
        setError(res.error?.message || "Failed to create log source");
      }
    } catch {
      setError("Failed to create log source.");
    }
  };

  const handleDeactivate = async (id: number) => {
    await deactivateLogSourceApi(id);
    await loadSources();
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportLogSourcesApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `log-sources.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export log sources as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Authorized Log Sources</h2>
          <p className="text-sm text-slate-400">
            Manage telemetry collectors, parser bindings, and ingestion health.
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

      {createdKey && (
        <div className="rounded-lg border border-soc-low/50 bg-soc-low/10 px-4 py-3 text-xs text-green-200">
          Source created. Save this one-time ingestion key securely:{" "}
          <code className="font-mono text-white">{createdKey}</code>
        </div>
      )}

      {canWrite && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-4"
        >
          <h3 className="text-sm font-semibold text-white">Add Log Source</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
            <input
              type="text"
              required
              placeholder="Source name (e.g. prod-ssh-01)"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <select
              value={sourceType}
              onChange={(e) => setSourceType(e.target.value as SourceType)}
              aria-label="Source Type"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="linux_system">Linux System Logs</option>
              <option value="windows_event">Windows Event Exports</option>
              <option value="application">Application Logs</option>
              <option value="authentication">Authentication Logs</option>
              <option value="network_security">Network Security Logs</option>
            </select>
            <select
              value={parserType}
              onChange={(e) => setParserType(e.target.value as ParserType)}
              aria-label="Parser Type"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="linux_auth">Linux Auth Parser</option>
              <option value="json">JSON Parser</option>
              <option value="syslog">Syslog Parser</option>
              <option value="windows_event">Windows Event Parser</option>
              <option value="generic_app">Generic App Parser</option>
            </select>
          </div>
          <div className="flex gap-3">
            <input
              type="text"
              placeholder="Description"
              value={description}
              onChange={(e) => setDescription(e.target.value)}
              className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <button
              type="submit"
              className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300"
            >
              Add Source
            </button>
          </div>
        </form>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading log sources...</p>
        ) : sources.length === 0 ? (
          <p className="text-sm text-slate-400">No log sources configured yet.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Parser</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2 pr-4">Last Seen</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {sources.map((src) => (
                <tr key={src.id}>
                  <td className="py-2 pr-4 text-white font-medium">{src.name}</td>
                  <td className="py-2 pr-4 text-slate-300">{src.source_type}</td>
                  <td className="py-2 pr-4 text-soc-accent">{src.parser_type}</td>
                  <td className="py-2 pr-4">{src.connection_status}</td>
                  <td className="py-2 pr-4 text-xs text-slate-400">
                    {src.last_seen_at || "Never"}
                  </td>
                  <td className="py-2">
                    {canWrite && src.is_active && (
                      <button
                        onClick={() => handleDeactivate(src.id)}
                        className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                      >
                        Deactivate
                      </button>
                    )}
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
