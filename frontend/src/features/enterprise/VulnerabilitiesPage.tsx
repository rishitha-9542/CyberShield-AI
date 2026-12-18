import React, { useEffect, useState } from "react";
import {
  createVulnerability,
  exportVulnerabilitiesApi,
  fetchVulnerabilities,
  VulnerabilityItem,
} from "../../api/enterprise";
import { useAuth } from "../../context/AuthContext";

export const VulnerabilitiesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const [items, setItems] = useState<VulnerabilityItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [search, setSearch] = useState("");
  const [title, setTitle] = useState("");
  const [cveId, setCveId] = useState("");
  const [cvssScore, setCvssScore] = useState("");

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchVulnerabilities(search ? { search } : undefined);
      setItems(res.items || []);
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to load vulnerabilities");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    try {
      await createVulnerability({
        title,
        cve_id: cveId || null,
        cvss_score: cvssScore ? Number(cvssScore) : null,
      });
      setTitle("");
      setCveId("");
      setCvssScore("");
      await load();
    } catch (err: any) {
      setError(err?.response?.data?.error?.message || "Failed to create vulnerability");
    }
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportVulnerabilitiesApi({
        format,
        search: search || undefined,
      });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `vulnerabilities.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export vulnerabilities as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex items-center justify-between">
        <div>
          <h2 className="text-2xl font-bold text-white">Vulnerability Management</h2>
          <p className="text-sm text-slate-400">
            Authorized CVE inventory, CVSS scoring, and risk-based prioritization
          </p>
        </div>
        <div className="flex gap-2">
          <input
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Search CVE or title..."
            className="px-3 py-1.5 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <button
            onClick={load}
            className="px-3 py-1.5 rounded bg-soc-accent text-slate-950 font-semibold text-sm"
          >
            Search
          </button>
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-sm hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="px-3 py-1.5 rounded border border-soc-border bg-soc-panel text-slate-200 text-sm hover:text-white"
          >
            Export JSON
          </button>
        </div>
      </div>

      {error && <div className="p-3 rounded bg-red-950/60 border border-red-800 text-red-300 text-sm">{error}</div>}

      {hasPermission("vuln:write") && (
        <form onSubmit={handleCreate} className="p-4 rounded-xl bg-soc-panel border border-soc-border grid grid-cols-1 md:grid-cols-4 gap-3">
          <input
            value={title}
            onChange={(e) => setTitle(e.target.value)}
            placeholder="Vulnerability title"
            required
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <input
            value={cveId}
            onChange={(e) => setCveId(e.target.value)}
            placeholder="CVE-YYYY-NNNN (optional)"
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <input
            value={cvssScore}
            onChange={(e) => setCvssScore(e.target.value)}
            placeholder="CVSS 0.0-10.0 (optional)"
            type="number"
            step="0.1"
            min="0"
            max="10"
            className="px-3 py-2 rounded bg-slate-900 border border-soc-border text-sm text-white"
          />
          <button type="submit" className="px-4 py-2 rounded bg-soc-accent text-slate-950 font-semibold text-sm">
            Add Vulnerability
          </button>
        </form>
      )}

      <div className="rounded-xl bg-soc-panel border border-soc-border overflow-x-auto">
        {loading ? (
          <p className="p-6 text-slate-400">Loading vulnerabilities...</p>
        ) : items.length === 0 ? (
          <p className="p-6 text-slate-400">No vulnerabilities recorded.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-slate-400">
              <tr>
                <th className="p-3">CVE</th>
                <th className="p-3">Title</th>
                <th className="p-3">Severity</th>
                <th className="p-3">CVSS</th>
                <th className="p-3">Priority</th>
                <th className="p-3">Assets</th>
                <th className="p-3">Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {items.map((v) => (
                <tr key={v.id} className="hover:bg-slate-800/40">
                  <td className="p-3 font-mono text-sky-400">{v.cve_id || "—"}</td>
                  <td className="p-3 text-white font-medium">{v.title}</td>
                  <td className="p-3 uppercase text-xs font-semibold">{v.severity}</td>
                  <td className="p-3">{v.cvss_score ?? "N/A"}</td>
                  <td className="p-3 font-semibold text-amber-300">{v.priority_score}</td>
                  <td className="p-3">{v.affected_asset_count}</td>
                  <td className="p-3">{v.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
};
