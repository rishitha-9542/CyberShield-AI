import React, { useEffect, useState } from "react";
import {
  createRuleApi,
  deleteRuleApi,
  exportRulesApi,
  fetchMitreCoverageApi,
  fetchRules,
  simulateRuleApi,
  updateRuleApi,
} from "../../api/detection";
import { useAuth } from "../../context/AuthContext";
import type { AlertSeverity, DetectionRule, RuleType } from "../../types/detection";

export const DetectionRulesPage: React.FC = () => {
  const { hasPermission } = useAuth();
  const canWrite = hasPermission("rules:write");

  const [rules, setRules] = useState<DetectionRule[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [success, setSuccess] = useState<string | null>(null);

  const [name, setName] = useState("");
  const [description, setDescription] = useState("");
  const [category, setCategory] = useState("authentication");
  const [severity, setSeverity] = useState<AlertSeverity>("high");
  const [ruleType, setRuleType] = useState<RuleType>("match");
  const [field, setField] = useState("event_action");
  const [operator, setOperator] = useState("eq");
  const [value, setValue] = useState("login_failed");
  const [simResult, setSimResult] = useState<{
    evaluated_count: number;
    matched_count: number;
  } | null>(null);
  const [mitreTactics, setMitreTactics] = useState<
    Array<{ tactic: string; enabled_rules: number; total_rules: number }>
  >([]);

  const loadRules = async () => {
    setLoading(true);
    setError(null);
    try {
      const [res, mitreRes] = await Promise.all([
        fetchRules(),
        fetchMitreCoverageApi().catch(() => null),
      ]);
      if (res.success && res.data) setRules(res.data.rules);
      if (mitreRes?.success && mitreRes.data) setMitreTactics(mitreRes.data.tactics || []);
    } catch {
      setError("Failed to load detection rules.");
    } finally {
      setLoading(false);
    }
  };

  const handleSimulate = async () => {
    setError(null);
    setSimResult(null);
    try {
      const res = await simulateRuleApi({
        logic: "AND",
        conditions: [{ field, operator, value }],
      });
      if (res.success && res.data) {
        setSimResult({
          evaluated_count: res.data.evaluated_count,
          matched_count: res.data.matched_count,
        });
      }
    } catch {
      setError("Failed to run dry-run rule simulation.");
    }
  };

  useEffect(() => {
    loadRules();
  }, []);

  const handleCreate = async (e: React.FormEvent) => {
    e.preventDefault();
    setError(null);
    setSuccess(null);
    try {
      const conditionJson: Record<string, unknown> = {
        logic: "AND",
        conditions: [{ field, operator, value }],
      };
      if (ruleType === "threshold") {
        conditionJson.threshold = { count: 5, window_minutes: 10, group_by: ["source_ip"] };
      } else if (ruleType === "correlation") {
        conditionJson.correlation = {
          sequence_actions: ["login_failed", "login_success"],
          window_minutes: 15,
          group_by: ["source_ip"],
        };
      }

      const res = await createRuleApi({
        name,
        description,
        category,
        severity,
        rule_type: ruleType,
        condition_json: conditionJson,
      });
      if (res.success) {
        setSuccess("Detection rule created.");
        setName("");
        setDescription("");
        await loadRules();
      } else {
        setError(res.error?.message || "Failed to create rule");
      }
    } catch {
      setError("Failed to create detection rule.");
    }
  };

  const toggleRule = async (rule: DetectionRule) => {
    await updateRuleApi(rule.id, { is_enabled: !rule.is_enabled });
    await loadRules();
  };

  const handleDelete = async (ruleId: number) => {
    await deleteRuleApi(ruleId);
    await loadRules();
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportRulesApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `detection-rules.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export detection rules as ${format.toUpperCase()}.`);
    }
  };

  return (
    <div className="space-y-6">
      <header className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h2 className="text-2xl font-semibold text-white">Detection Rules Management</h2>
          <p className="text-sm text-slate-400">
            Configure deterministic match, threshold, and multi-event correlation rules.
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
      {success && (
        <div className="rounded-lg border border-soc-low/50 bg-soc-low/10 px-4 py-2 text-sm text-green-300">
          {success}
        </div>
      )}

      {canWrite && (
        <form
          onSubmit={handleCreate}
          className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-4"
        >
          <h3 className="text-sm font-semibold text-white">Create Detection Rule</h3>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-3">
            <input
              type="text"
              required
              placeholder="Rule name"
              value={name}
              onChange={(e) => setName(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <input
              type="text"
              required
              placeholder="Category"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <select
              value={severity}
              onChange={(e) => setSeverity(e.target.value as AlertSeverity)}
              aria-label="Rule Severity"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
              <option value="low">Low</option>
              <option value="info">Info</option>
            </select>
            <select
              value={ruleType}
              onChange={(e) => setRuleType(e.target.value as RuleType)}
              aria-label="Rule Type"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="match">Event Match</option>
              <option value="threshold">Threshold</option>
              <option value="correlation">Correlation</option>
            </select>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <input
              type="text"
              placeholder="Event field (e.g. event_action)"
              value={field}
              onChange={(e) => setField(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
            <select
              value={operator}
              onChange={(e) => setOperator(e.target.value)}
              aria-label="Condition Operator"
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            >
              <option value="eq">Equals (eq)</option>
              <option value="neq">Not Equals (neq)</option>
              <option value="contains">Contains</option>
              <option value="icontains">Contains (case-insensitive)</option>
            </select>
            <input
              type="text"
              placeholder="Expected value"
              value={value}
              onChange={(e) => setValue(e.target.value)}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-2 text-sm text-white"
            />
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
              type="button"
              onClick={handleSimulate}
              className="rounded-lg border border-soc-accent px-4 py-2 text-sm font-semibold text-soc-accent hover:bg-slate-800"
            >
              Dry-Run Simulate
            </button>
            <button
              type="submit"
              className="rounded-lg bg-soc-accent px-4 py-2 text-sm font-semibold text-slate-950 hover:bg-sky-300"
            >
              Create Rule
            </button>
          </div>
          {simResult && (
            <p className="text-xs text-sky-300">
              Dry-Run Simulation: {simResult.matched_count} matched out of{" "}
              {simResult.evaluated_count} recent events (no alerts created).
            </p>
          )}
        </form>
      )}

      {mitreTactics.length > 0 && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-4">
          <h3 className="text-xs font-semibold uppercase tracking-wider text-slate-400 mb-2">
            MITRE ATT&amp;CK Tactic Coverage
          </h3>
          <div className="flex flex-wrap gap-2">
            {mitreTactics.map((t) => (
              <span
                key={t.tactic}
                className="rounded-lg border border-soc-border bg-soc-bg px-3 py-1 text-xs text-slate-200"
              >
                {t.tactic}: {t.enabled_rules}/{t.total_rules} enabled
              </span>
            ))}
          </div>
        </div>
      )}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading detection rules...</p>
        ) : rules.length === 0 ? (
          <p className="text-sm text-slate-400">No detection rules configured.</p>
        ) : (
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Name</th>
                <th className="py-2 pr-4">Type</th>
                <th className="py-2 pr-4">Severity</th>
                <th className="py-2 pr-4">MITRE</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {rules.map((r) => (
                <tr key={r.id}>
                  <td className="py-2 pr-4 text-white font-medium">{r.name}</td>
                  <td className="py-2 pr-4 text-slate-300">{r.rule_type}</td>
                  <td className="py-2 pr-4 uppercase text-xs font-semibold text-soc-high">
                    {r.severity}
                  </td>
                  <td className="py-2 pr-4 text-xs text-slate-400">
                    {r.mitre_technique || "—"}
                  </td>
                  <td className="py-2 pr-4">{r.is_enabled ? "Enabled" : "Disabled"}</td>
                  <td className="py-2 flex gap-2">
                    {canWrite && (
                      <>
                        <button
                          onClick={() => toggleRule(r)}
                          className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                        >
                          {r.is_enabled ? "Disable" : "Enable"}
                        </button>
                        {!r.is_system && (
                          <button
                            onClick={() => handleDelete(r.id)}
                            className="rounded border border-soc-critical/50 px-2 py-1 text-xs text-red-300 hover:bg-red-950/40"
                          >
                            Delete
                          </button>
                        )}
                      </>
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
