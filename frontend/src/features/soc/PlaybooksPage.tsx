import React, { useCallback, useEffect, useState } from "react";
import { BookOpen, CheckCircle2, Circle, Plus, ShieldCheck } from "lucide-react";
import {
  attachPlaybookToIncident,
  createPlaybook,
  fetchIncidentPlaybookRuns,
  fetchPlaybooks,
  IncidentPlaybookRun,
  ResponsePlaybook,
  updatePlaybookRunStep,
} from "../../api/playbooks";

export const PlaybooksPage: React.FC = () => {
  const [playbooks, setPlaybooks] = useState<ResponsePlaybook[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [incidentIdInput, setIncidentIdInput] = useState("");
  const [runs, setRuns] = useState<IncidentPlaybookRun[]>([]);
  const [runsLoading, setRunsLoading] = useState(false);
  const [selectedPlaybookId, setSelectedPlaybookId] = useState<string>("");

  const [showCreate, setShowCreate] = useState(false);
  const [code, setCode] = useState("");
  const [title, setTitle] = useState("");
  const [category, setCategory] = useState("credential_compromise");
  const [severityScope, setSeverityScope] = useState("high");
  const [description, setDescription] = useState("");
  const [stepTitle, setStepTitle] = useState("");
  const [stepGuidance, setStepGuidance] = useState("");
  const [searchQuery, setSearchQuery] = useState("");
  const [severityFilter, setSeverityFilter] = useState("");
  const [actionMessage, setActionMessage] = useState<string | null>(null);

  const loadPlaybooks = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const items = await fetchPlaybooks();
      setPlaybooks(items);
      if (items.length > 0) {
        setSelectedPlaybookId((prev) => prev || String(items[0].id));
      }
    } catch {
      setError("Failed to load defensive response playbooks.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadPlaybooks();
  }, [loadPlaybooks]);

  const handleLoadIncidentRuns = async (e: React.FormEvent) => {
    e.preventDefault();
    const idNum = Number(incidentIdInput);
    if (!idNum) return;
    setRunsLoading(true);
    setActionMessage(null);
    try {
      const items = await fetchIncidentPlaybookRuns(idNum);
      setRuns(items);
    } catch {
      setActionMessage("Could not load playbook runs for that incident.");
    } finally {
      setRunsLoading(false);
    }
  };

  const handleAttach = async () => {
    const idNum = Number(incidentIdInput);
    const pbId = Number(selectedPlaybookId);
    if (!idNum || !pbId) return;
    setActionMessage(null);
    try {
      await attachPlaybookToIncident(idNum, pbId);
      const items = await fetchIncidentPlaybookRuns(idNum);
      setRuns(items);
      setActionMessage("Playbook attached to incident.");
    } catch {
      setActionMessage("Failed to attach playbook to incident.");
    }
  };

  const handleToggleStep = async (runId: number, stepNumber: number, currentCompleted: boolean) => {
    try {
      const updated = await updatePlaybookRunStep(runId, stepNumber, !currentCompleted, "");
      setRuns((prev) => prev.map((r) => (r.id === runId ? updated : r)));
    } catch {
      setActionMessage("Failed to update checklist step.");
    }
  };

  const handleCreatePlaybook = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!code.trim() || !title.trim() || !stepTitle.trim()) return;
    try {
      await createPlaybook({
        code: code.trim(),
        title: title.trim(),
        category,
        severity_scope: severityScope,
        description: description.trim(),
        steps_json: [
          {
            step_number: 1,
            title: stepTitle.trim(),
            guidance: stepGuidance.trim() || "Follow standard defensive verification.",
            required: true,
          },
        ],
      });
      setShowCreate(false);
      setCode("");
      setTitle("");
      setDescription("");
      setStepTitle("");
      setStepGuidance("");
      await loadPlaybooks();
    } catch {
      setError("Failed to create custom playbook.");
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <BookOpen className="w-6 h-6 text-soc-accent" />
            Defensive Response Playbooks
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Standardized SOC triage checklists and incident response workflows.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate((v) => !v)}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-soc-accent text-slate-950 font-semibold text-sm hover:opacity-90"
        >
          <Plus className="w-4 h-4" />
          New Playbook
        </button>
      </div>

      {showCreate && (
        <form
          onSubmit={handleCreatePlaybook}
          className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-white uppercase tracking-wider">
            Create Defensive Playbook
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              value={code}
              onChange={(e) => setCode(e.target.value)}
              placeholder="Code (e.g. PB-PHISH-004)"
              required
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
            <input
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="Playbook Title"
              required
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white md:col-span-2"
            />
            <select
              value={severityScope}
              onChange={(e) => setSeverityScope(e.target.value)}
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              placeholder="Category"
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
            <input
              value={stepTitle}
              onChange={(e) => setStepTitle(e.target.value)}
              placeholder="Step 1 Title"
              required
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
            <input
              value={stepGuidance}
              onChange={(e) => setStepGuidance(e.target.value)}
              placeholder="Step 1 Guidance"
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
          </div>
          <textarea
            value={description}
            onChange={(e) => setDescription(e.target.value)}
            placeholder="Description..."
            rows={2}
            className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
          />
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowCreate(false)}
              className="px-4 py-2 rounded-lg border border-slate-700 text-sm text-slate-300"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-2 rounded-lg bg-soc-accent text-slate-950 font-semibold text-sm"
            >
              Save Playbook
            </button>
          </div>
        </form>
      )}

      {error && (
        <div className="p-4 rounded-xl bg-red-950/40 border border-red-800 text-red-200 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button
            type="button"
            onClick={loadPlaybooks}
            className="px-3 py-1 rounded bg-red-900/60 hover:bg-red-800 text-xs"
          >
            Retry
          </button>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-slate-400 text-sm">Loading playbooks...</div>
      ) : (
        <div className="space-y-4">
          <div className="flex flex-wrap gap-3">
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Search playbooks by code or title..."
              aria-label="Search playbooks"
              className="flex-1 min-w-[220px] px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
            <select
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
              aria-label="Filter playbook severity"
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            >
              <option value="">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
            </select>
          </div>
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {playbooks
              .filter((pb) => {
                const q = searchQuery.trim().toLowerCase();
                const matchesQuery =
                  !q ||
                  pb.code.toLowerCase().includes(q) ||
                  pb.title.toLowerCase().includes(q) ||
                  pb.category.toLowerCase().includes(q);
                const matchesSeverity =
                  !severityFilter || pb.severity_scope.toLowerCase() === severityFilter;
                return matchesQuery && matchesSeverity;
              })
              .map((pb) => (
                <div
                  key={pb.id}
                  className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-3"
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <span className="text-xs font-mono text-soc-accent">{pb.code}</span>
                      <h3 className="text-base font-semibold text-white mt-0.5">{pb.title}</h3>
                    </div>
                    <span className="px-2.5 py-1 rounded-full text-xs uppercase font-semibold bg-slate-800 text-slate-200">
                      {pb.severity_scope}
                    </span>
                  </div>
                  <p className="text-xs text-slate-400">{pb.description}</p>
                  <div className="space-y-2 pt-2 border-t border-slate-800">
                    {(pb.steps_json || []).map((step) => (
                      <div key={step.step_number} className="text-xs text-slate-300">
                        <span className="font-semibold text-white">
                          {step.step_number}. {step.title}
                        </span>
                        <p className="text-slate-400 ml-4">{step.guidance}</p>
                      </div>
                    ))}
                  </div>
                </div>
              ))}
          </div>
        </div>
      )}

      <div className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4">
        <h2 className="text-base font-semibold text-white flex items-center gap-2">
          <ShieldCheck className="w-5 h-5 text-soc-accent" />
          Incident Playbook Checklist Tracker
        </h2>
        <form onSubmit={handleLoadIncidentRuns} className="flex flex-wrap items-center gap-3">
          <input
            type="number"
            min={1}
            value={incidentIdInput}
            onChange={(e) => setIncidentIdInput(e.target.value)}
            placeholder="Incident ID"
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white w-40"
          />
          <button
            type="submit"
            className="px-4 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-sm text-white"
          >
            Load Runs
          </button>
          <select
            value={selectedPlaybookId}
            onChange={(e) => setSelectedPlaybookId(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
          >
            {playbooks.map((pb) => (
              <option key={pb.id} value={pb.id}>
                {pb.code} — {pb.title}
              </option>
            ))}
          </select>
          <button
            type="button"
            onClick={handleAttach}
            className="px-4 py-2 rounded-lg bg-soc-accent text-slate-950 font-semibold text-sm"
          >
            Attach to Incident
          </button>
        </form>

        {actionMessage && <p className="text-xs text-soc-accent">{actionMessage}</p>}

        {runsLoading ? (
          <p className="text-xs text-slate-400">Loading incident playbook runs...</p>
        ) : runs.length === 0 ? (
          <p className="text-xs text-slate-500">
            Enter an Incident ID to view or attach defensive playbook checklists.
          </p>
        ) : (
          <div className="space-y-3">
            {runs.map((run) => (
              <div key={run.id} className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                <div className="flex items-center justify-between text-xs">
                  <span className="font-semibold text-white">
                    Run #{run.id} (Incident #{run.incident_id})
                  </span>
                  <span className="px-2 py-0.5 rounded bg-slate-800 text-slate-200 uppercase">
                    {run.status}
                  </span>
                </div>
                {(run.step_states || []).map((st) => (
                  <button
                    key={st.step_number}
                    type="button"
                    onClick={() => handleToggleStep(run.id, st.step_number, st.completed)}
                    className="w-full flex items-start gap-2 text-left p-2 rounded hover:bg-slate-900 transition text-xs"
                  >
                    {st.completed ? (
                      <CheckCircle2 className="w-4 h-4 text-emerald-400 mt-0.5 shrink-0" />
                    ) : (
                      <Circle className="w-4 h-4 text-slate-500 mt-0.5 shrink-0" />
                    )}
                    <div>
                      <div className={st.completed ? "line-through text-slate-500" : "text-slate-200 font-medium"}>
                        {st.step_number}. {st.title}
                      </div>
                      <div className="text-slate-400">{st.guidance}</div>
                    </div>
                  </button>
                ))}
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
};
