import React, { useEffect, useState } from "react";
import {
  createIntegration,
  exportIntegrationsApi,
  fetchIntegrations,
  fetchWebhooks,
  IntegrationItem,
  syncIntegration,
} from "../../api/enterprise";
import { useAuth } from "../../context/AuthContext";

export const EnterpriseIntegrationsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [integrations, setIntegrations] = useState<IntegrationItem[]>([]);
  const [webhooks, setWebhooks] = useState<any[]>([]);
  const [loading, setLoading] = useState(true);
  const [exporting, setExporting] = useState(false);
  const [exportMessage, setExportMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [endpointUrl, setEndpointUrl] = useState("");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [intRes, whRes] = await Promise.all([fetchIntegrations(), fetchWebhooks()]);
      setIntegrations(intRes.items || []);
      setWebhooks(whRes.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load enterprise integrations");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    try {
      await createIntegration({
        name,
        integration_type: "ticketing",
        endpoint_url: endpointUrl,
      });
      setName("");
      setEndpointUrl("");
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to create integration");
    }
  };

  const handleSync = async (id: number) => {
    try {
      await syncIntegration(id);
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Sync failed");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setExporting(true);
    setExportMessage(null);
    setError(null);
    try {
      const blob = await exportIntegrationsApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `integrations.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
      setExportMessage(`Exported integrations as ${format.toUpperCase()}.`);
    } catch {
      setError(`Failed to export integrations as ${format.toUpperCase()}.`);
    } finally {
      setExporting(false);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-bold text-white">Enterprise Integrations & Webhooks</h2>
          <p className="text-sm text-slate-400">
            SSRF-validated external connectors, encrypted credentials, and HMAC-signed webhooks
          </p>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            disabled={exporting}
            onClick={() => handleExport("csv")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-xs font-semibold hover:text-white disabled:opacity-50"
          >
            {exporting ? "Exporting..." : "Export CSV"}
          </button>
          <button
            type="button"
            disabled={exporting}
            onClick={() => handleExport("json")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-xs font-semibold hover:text-white disabled:opacity-50"
          >
            {exporting ? "Exporting..." : "Export JSON"}
          </button>
        </div>
      </div>

      {exportMessage && (
        <div className="p-3 rounded bg-emerald-950/60 border border-emerald-800 text-emerald-300 text-sm">
          {exportMessage}
        </div>
      )}
      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {hasPermission("integrations:admin") && (
        <form onSubmit={handleCreate} className="p-4 rounded-xl bg-soc-panel border border-soc-border flex flex-wrap gap-3">
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="Integration name"
            required
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <input
            value={endpointUrl}
            onChange={(e) => setEndpointUrl(e.target.value)}
            placeholder="https://api.example.com/webhook"
            required
            className="flex-1 min-w-[240px] px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <button type="submit" className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm">
            Add Integration
          </button>
        </form>
      )}

      {loading ? (
        <p className="text-slate-400">Loading integrations...</p>
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div className="rounded-xl bg-soc-panel border border-soc-border p-4">
            <h3 className="font-semibold text-white mb-3">Configured Integrations ({integrations.length})</h3>
            {integrations.length === 0 ? (
              <p className="text-sm text-slate-400">No integrations configured.</p>
            ) : (
              <div className="space-y-3">
                {integrations.map((i) => (
                  <div key={i.id} className="p-3 rounded bg-slate-900/70 border border-soc-border flex justify-between items-center text-sm">
                    <div>
                      <p className="text-white font-medium">{i.name}</p>
                      <p className="text-xs text-slate-400">{i.endpoint_url}</p>
                      <p className="text-xs text-emerald-400 mt-1">Health: {i.health_status}</p>
                    </div>
                    {hasPermission("integrations:write") && (
                      <button
                        onClick={() => handleSync(i.id)}
                        className="px-3 py-1 rounded bg-slate-800 text-sky-400 text-xs"
                      >
                        Sync Now
                      </button>
                    )}
                  </div>
                ))}
              </div>
            )}
          </div>

          <div className="rounded-xl bg-soc-panel border border-soc-border p-4">
            <h3 className="font-semibold text-white mb-3">Webhook Subscriptions ({webhooks.length})</h3>
            {webhooks.length === 0 ? (
              <p className="text-sm text-slate-400">No webhook subscriptions configured.</p>
            ) : (
              <div className="space-y-3">
                {webhooks.map((w) => (
                  <div key={w.id} className="p-3 rounded bg-slate-900/70 border border-soc-border text-sm">
                    <p className="text-white font-medium">{w.name}</p>
                    <p className="text-xs text-slate-400">{w.target_url}</p>
                  </div>
                ))}
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
