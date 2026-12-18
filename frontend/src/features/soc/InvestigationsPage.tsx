import React, { useEffect, useState } from "react";
import {
  addFindingApi,
  createInvestigationApi,
  exportInvestigationsApi,
  fetchInvestigationDetail,
  fetchInvestigations,
} from "../../api/soc";
import { useAuth } from "../../context/AuthContext";
import type {
  InvestigationEvidenceItem,
  InvestigationFindingItem,
  InvestigationItem,
} from "../../types/soc";

export const InvestigationsPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("investigations:write");

  const [investigations, setInvestigations] = useState<InvestigationItem[]>([]);
  const [selected, setSelected] = useState<InvestigationItem | null>(null);
  const [findings, setFindings] = useState<InvestigationFindingItem[]>([]);
  const [evidence, setEvidence] = useState<InvestigationEvidenceItem[]>([]);
  const [incidentId, setIncidentId] = useState("");
  const [title, setTitle] = useState("");
  const [hypothesis, setHypothesis] = useState("");
  const [findingType, setFindingType] = useState<"observed_evidence" | "hypothesis" | "assumption">(
    "observed_evidence"
  );
  const [findingTitle, setFindingTitle] = useState("");
  const [findingDesc, setFindingDesc] = useState("");
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchInvestigations();
      if (res.success && res.data) setInvestigations(res.data.investigations);
    } catch {
      setError("Failed to load investigations.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const openDetail = async (id: number) => {
    const res = await fetchInvestigationDetail(id);
    if (res.success && res.data) {
      setSelected(res.data.investigation);
      setFindings(res.data.findings);
      setEvidence(res.data.evidence);
    }
  };

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    try {
      const res = await createInvestigationApi({
        incident_id: Number(incidentId),
        title,
        hypothesis,
      });
      if (res.success) {
        setTitle("");
        setHypothesis("");
        await load();
      } else {
        setError(res.error?.message || "Failed to create investigation.");
      }
    } catch {
      setError("Failed to create investigation.");
    }
  };

  const handleAddFinding = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!selected) return;
    await addFindingApi(selected.id, {
      finding_type: findingType,
      title: findingTitle,
      description: findingDesc,
      confidence: findingType === "observed_evidence" ? 95 : 50,
    });
    setFindingTitle("");
    setFindingDesc("");
    await openDetail(selected.id);
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportInvestigationsApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `investigations.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export investigations as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Investigation Workspace</h2>
          <p className="text-sm text-slate-400">
            Organize hypotheses, observed event evidence, and findings clearly separated from
            assumptions.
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
      </header>

      {error && (
        <div className="rounded-lg border border-soc-critical/50 bg-soc-critical/10 px-4 py-2 text-sm text-red-300">
          {error}
        </div>
      )}

      {canWrite && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-3"
        >
          <h3 className="text-sm font-semibold text-white">Start Investigation</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="number"
              required
              placeholder="Incident ID"
              value={incidentId}
              onChange={(e) => setIncidentId(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <input
              type="text"
              required
              placeholder="Investigation title"
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <input
              type="text"
              placeholder="Initial hypothesis"
              value={hypothesis}
              onChange={(e) => setHypothesis(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
          </div>
          <button
            type="submit"
            className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950"
          >
            Create Investigation
          </button>
        </form>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading investigations...</p>
        ) : investigations.length === 0 ? (
          <p className="text-sm text-slate-400">No investigations created yet.</p>
        ) : (
          <div className="space-y-2">
            {investigations.map((inv) => (
              <div
                key={inv.id}
                onClick={() => openDetail(inv.id)}
                className="flex justify-between items-center border-b border-soc-border/60 pb-2 cursor-pointer hover:bg-slate-800/50 p-2 rounded"
              >
                <div>
                  <span className="font-mono text-xs text-soc-accent mr-2">
                    {inv.investigation_ref}
                  </span>
                  <span className="text-sm text-white font-medium">{inv.title}</span>
                </div>
                <span className="text-xs text-slate-400">
                  Incident #{inv.incident_id} • {inv.status}
                </span>
              </div>
            ))}
          </div>
        )}
      </div>

      {selected && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-6 space-y-4">
          <h3 className="text-lg font-semibold text-white">
            {selected.investigation_ref} — {selected.title}
          </h3>
          {canWrite && (
            <form onSubmit={handleAddFinding} className="grid grid-cols-1 md:grid-cols-4 gap-3">
              <select
                value={findingType}
                onChange={(e) =>
                  setFindingType(
                    e.target.value as "observed_evidence" | "hypothesis" | "assumption"
                  )
                }
                aria-label="Finding Type"
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
              >
                <option value="observed_evidence">Observed Evidence</option>
                <option value="hypothesis">Hypothesis</option>
                <option value="assumption">Assumption</option>
              </select>
              <input
                type="text"
                required
                placeholder="Finding title"
                value={findingTitle}
                onChange={(e) => setFindingTitle(e.target.value)}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
              />
              <input
                type="text"
                required
                placeholder="Finding details"
                value={findingDesc}
                onChange={(e) => setFindingDesc(e.target.value)}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-xs text-white"
              />
              <button
                type="submit"
                className="rounded-lg bg-soc-accent px-3 py-2 text-xs font-semibold text-slate-950"
              >
                Record Finding
              </button>
            </form>
          )}
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
            <div>
              <h4 className="font-semibold text-white mb-2">Findings ({findings.length})</h4>
              {findings.map((f) => (
                <div key={f.id} className="rounded bg-soc-bg p-2 mb-2 border border-soc-border">
                  <span className="uppercase text-soc-accent font-semibold">[{f.finding_type}]</span>{" "}
                  <strong className="text-white">{f.title}</strong>
                  <p className="text-slate-300 mt-1">{f.description}</p>
                </div>
              ))}
            </div>
            <div>
              <h4 className="font-semibold text-white mb-2">Evidence Items ({evidence.length})</h4>
              {evidence.map((e) => (
                <div key={e.id} className="rounded bg-soc-bg p-2 mb-2 border border-soc-border">
                  <span className="text-soc-high">{e.evidence_type}</span>: {e.reference_id}
                  <p className="text-slate-400">{e.summary}</p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
