import React, { useEffect, useState } from "react";
import {
  createThreatIocApi,
  expireStaleIocsApi,
  exportThreatIocsApi,
  fetchThreatFeeds,
  fetchThreatIocs,
  fetchThreatMatches,
  lookupThreatIocApi,
  runThreatMatchApi,
} from "../../api/intelligence";
import { useAuth } from "../../context/AuthContext";
import type { ThreatFeedItem, ThreatIocItem, ThreatMatchItem } from "../../types/intelligence";

export const ThreatIntelPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("ti:write");

  const [feeds, setFeeds] = useState<ThreatFeedItem[]>([]);
  const [iocs, setIocs] = useState<ThreatIocItem[]>([]);
  const [matches, setMatches] = useState<ThreatMatchItem[]>([]);
  const [iocType, setIocType] = useState("ip");
  const [iocValue, setIocValue] = useState("");
  const [lookupValue, setLookupValue] = useState("");
  const [lookupResult, setLookupResult] = useState<{
    query: string;
    matched: boolean;
    indicators: ThreatIocItem[];
    recent_matches: ThreatMatchItem[];
  } | null>(null);
  const [statusMessage, setStatusMessage] = useState<string | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [fRes, iRes, mRes] = await Promise.all([
        fetchThreatFeeds(),
        fetchThreatIocs(),
        fetchThreatMatches(),
      ]);
      if (fRes.success && fRes.data) setFeeds(fRes.data.feeds);
      if (iRes.success && iRes.data) setIocs(iRes.data.iocs);
      if (mRes.success && mRes.data) setMatches(mRes.data.matches);
    } catch {
      setError("Failed to load Threat Intelligence data.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleAddIoc = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await createThreatIocApi({
        ioc_type: iocType,
        value: iocValue,
        severity: "high",
        confidence: 85,
      });
      if (res.success) {
        setIocValue("");
        await load();
      } else {
        setError(res.error?.message || "Invalid IOC.");
      }
    } catch {
      setError("Failed to add IOC.");
    }
  };

  const handleRunMatch = async () => {
    await runThreatMatchApi();
    await load();
  };

  const handleExpireStale = async () => {
    setError(null);
    setStatusMessage(null);
    try {
      const res = await expireStaleIocsApi();
      if (res.success && res.data) {
        setStatusMessage(`Expired ${res.data.expired_count} stale indicator(s).`);
        await load();
      }
    } catch {
      setError("Failed to run IOC expiration sweep.");
    }
  };

  const handleLookup = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!lookupValue.trim()) return;
    setError(null);
    try {
      const res = await lookupThreatIocApi(lookupValue.trim());
      if (res.success && res.data) {
        setLookupResult(res.data);
      } else {
        setError(res.error?.message || "Lookup failed.");
      }
    } catch {
      setError("Failed to look up observable.");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportThreatIocsApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `threat-iocs.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export IOCs as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Threat Intelligence & IOCs</h2>
          <p className="text-sm text-slate-400">
            Manage STIX2/JSON/CSV feeds, normalized IOCs, and event matches.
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
                onClick={handleExpireStale}
                className="rounded-lg border border-soc-border bg-soc-panel px-3 py-2 text-xs font-semibold text-slate-200 hover:text-white"
              >
                Expire Stale IOCs
              </button>
              <button
                onClick={handleRunMatch}
                className="rounded-lg bg-soc-accent px-3 py-2 text-xs font-semibold text-slate-950"
              >
                Match IOCs Against Events
              </button>
            </>
          )}
        </div>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}
      {statusMessage && <p className="text-sm text-emerald-300">{statusMessage}</p>}

      <form
        onSubmit={handleLookup}
        className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3"
      >
        <div className="flex flex-wrap gap-3 items-center">
          <input
            type="text"
            placeholder="Lookup observable (IP, domain, URL, or file hash)"
            value={lookupValue}
            onChange={(e) => setLookupValue(e.target.value)}
            className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-slate-800 hover:bg-slate-700 px-4 py-2 text-sm font-semibold text-white"
          >
            Lookup Observable
          </button>
        </div>
        {lookupResult && (
          <div className="text-xs text-slate-300 border-t border-soc-border/50 pt-3">
            <span className="font-semibold text-white">Query:</span> {lookupResult.query} —{" "}
            <span className={lookupResult.matched ? "text-red-300 font-semibold" : "text-emerald-300"}>
              {lookupResult.matched
                ? `${lookupResult.indicators.length} active IOC match(es), ${lookupResult.recent_matches.length} recent event(s)`
                : "No active IOC match"}
            </span>
          </div>
        )}
      </form>

      {canWrite && (
        <form
          onSubmit={handleAddIoc}
          className="rounded-xl border border-soc-border bg-soc-panel p-5 flex flex-wrap gap-3"
        >
          <select
            value={iocType}
            onChange={(e) => setIocType(e.target.value)}
            aria-label="IOC Type"
            className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
          >
            <option value="ip">IP Address</option>
            <option value="domain">Domain</option>
            <option value="url">URL</option>
            <option value="sha256">SHA-256</option>
            <option value="md5">MD5</option>
          </select>
          <input
            type="text"
            required
            placeholder="Indicator value (e.g. 203.0.113.88)"
            value={iocValue}
            onChange={(e) => setIocValue(e.target.value)}
            className="flex-1 rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
          />
          <button
            type="submit"
            className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950"
          >
            Add IOC
          </button>
        </form>
      )}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">Indicators ({iocs.length})</h3>
          {loading ? (
            <p className="text-xs text-slate-400">Loading IOCs...</p>
          ) : iocs.length === 0 ? (
            <p className="text-xs text-slate-400">No IOCs registered.</p>
          ) : (
            <div className="space-y-2 text-xs">
              {iocs.map((i) => (
                <div key={i.id} className="flex justify-between border-b border-soc-border/50 pb-2">
                  <span className="font-mono text-white">
                    [{i.ioc_type}] {i.value}
                  </span>
                  <span className="text-soc-high">{i.confidence}%</span>
                </div>
              ))}
            </div>
          )}
        </div>

        <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
          <h3 className="text-sm font-semibold text-white mb-3">
            Feeds ({feeds.length}) & Event Matches ({matches.length})
          </h3>
          {matches.length === 0 ? (
            <p className="text-xs text-slate-400">No IOC matches detected yet.</p>
          ) : (
            <div className="space-y-2 text-xs">
              {matches.map((m) => (
                <div key={m.id} className="rounded bg-soc-bg p-2 border border-soc-border">
                  Event #{m.event_id} matched {m.matched_field}={m.matched_value}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
