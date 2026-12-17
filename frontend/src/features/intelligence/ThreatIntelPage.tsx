import React, { useEffect, useState } from "react";
import {
  createThreatIocApi,
  fetchThreatFeeds,
  fetchThreatIocs,
  fetchThreatMatches,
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

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap justify-between items-center gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Threat Intelligence & IOCs</h2>
          <p className="text-sm text-slate-400">
            Manage STIX2/JSON/CSV feeds, normalized IOCs, and event matches.
          </p>
        </div>
        {canWrite && (
          <button
            onClick={handleRunMatch}
            className="rounded-lg bg-soc-accent px-3 py-2 text-xs font-semibold text-slate-950"
          >
            Match IOCs Against Events
          </button>
        )}
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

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
