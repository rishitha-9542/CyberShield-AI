import React, { useCallback, useEffect, useState } from "react";
import { KeyRound, Plus, ShieldCheck } from "lucide-react";
import {
  createRole,
  fetchRolesAndPermissions,
  PermissionItem,
  RoleItem,
  updateRolePermissions,
} from "../../api/roles";

export const RolesPage: React.FC = () => {
  const [roles, setRoles] = useState<RoleItem[]>([]);
  const [permissions, setPermissions] = useState<PermissionItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [message, setMessage] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [newName, setNewName] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [newPerms, setNewPerms] = useState<string[]>([]);

  const loadData = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const res = await fetchRolesAndPermissions();
      setRoles(res.roles);
      setPermissions(res.permissions);
    } catch {
      setError("Failed to load RBAC roles and permissions.");
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    loadData();
  }, [loadData]);

  const handleToggleNewPerm = (code: string) => {
    setNewPerms((prev) =>
      prev.includes(code) ? prev.filter((c) => c !== code) : [...prev, code]
    );
  };

  const handleCreateRole = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newName.trim() || newPerms.length === 0) return;
    setMessage(null);
    try {
      await createRole({
        name: newName.trim(),
        description: newDescription.trim() || "Custom RBAC role",
        permissions: newPerms,
      });
      setShowCreate(false);
      setNewName("");
      setNewDescription("");
      setNewPerms([]);
      setMessage("Custom role created.");
      await loadData();
    } catch {
      setError("Failed to create role. Ensure name is unique and permissions are selected.");
    }
  };

  const handleToggleRolePerm = async (role: RoleItem, permCode: string) => {
    const nextPerms = role.permissions.includes(permCode)
      ? role.permissions.filter((c) => c !== permCode)
      : [...role.permissions, permCode];
    if (nextPerms.length === 0) return;
    setMessage(null);
    try {
      const updated = await updateRolePermissions(role.id, nextPerms);
      setRoles((prev) => prev.map((r) => (r.id === role.id ? updated : r)));
      setMessage(`Updated permissions for ${role.name}.`);
    } catch {
      setError(`Failed to update permissions for ${role.name}.`);
    }
  };

  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-center justify-between gap-4">
        <div>
          <h1 className="text-2xl font-bold text-white flex items-center gap-2">
            <KeyRound className="w-6 h-6 text-soc-accent" />
            Roles & Permissions Matrix
          </h1>
          <p className="text-sm text-slate-400 mt-1">
            Inspect system roles, manage custom RBAC roles, and audit permission assignments.
          </p>
        </div>
        <button
          type="button"
          onClick={() => setShowCreate((v) => !v)}
          className="inline-flex items-center gap-2 px-4 py-2 rounded-lg bg-soc-accent text-slate-950 font-semibold text-sm hover:opacity-90"
        >
          <Plus className="w-4 h-4" />
          New Custom Role
        </button>
      </div>

      {showCreate && (
        <form
          onSubmit={handleCreateRole}
          className="bg-slate-900/70 border border-slate-800 rounded-xl p-5 space-y-4"
        >
          <h2 className="text-sm font-semibold text-white uppercase tracking-wider">
            Create Custom Role
          </h2>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <input
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="Role name (e.g. Incident Responder)"
              required
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
            <input
              value={newDescription}
              onChange={(e) => setNewDescription(e.target.value)}
              placeholder="Description"
              className="px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-sm text-white"
            />
          </div>
          <div className="grid grid-cols-2 md:grid-cols-4 gap-2 max-h-48 overflow-y-auto p-3 rounded-lg bg-slate-950 border border-slate-800">
            {permissions.map((perm) => (
              <label key={perm.code} className="flex items-center gap-2 text-xs text-slate-300">
                <input
                  type="checkbox"
                  checked={newPerms.includes(perm.code)}
                  onChange={() => handleToggleNewPerm(perm.code)}
                />
                <span className="font-mono">{perm.code}</span>
              </label>
            ))}
          </div>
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
              Create Role
            </button>
          </div>
        </form>
      )}

      {message && <p className="text-xs text-emerald-400">{message}</p>}

      {error && (
        <div className="p-4 rounded-xl bg-red-950/40 border border-red-800 text-red-200 text-sm flex items-center justify-between">
          <span>{error}</span>
          <button
            type="button"
            onClick={loadData}
            className="px-3 py-1 rounded bg-red-900/60 hover:bg-red-800 text-xs"
          >
            Retry
          </button>
        </div>
      )}

      {loading ? (
        <div className="p-8 text-center text-slate-400 text-sm">Loading roles and permissions...</div>
      ) : (
        <div className="bg-slate-900/70 border border-slate-800 rounded-xl overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 text-slate-400 uppercase">
              <tr>
                <th className="px-4 py-3">Permission</th>
                {roles.map((r) => (
                  <th key={r.id} className="px-4 py-3 text-center">
                    <div className="text-white font-semibold flex items-center justify-center gap-1">
                      <ShieldCheck className="w-3.5 h-3.5 text-soc-accent" />
                      {r.name}
                    </div>
                    <div className="text-[10px] text-slate-500 font-normal">
                      {r.is_system ? "system" : "custom"}
                    </div>
                  </th>
                ))}
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800 text-slate-300">
              {permissions.map((perm) => (
                <tr key={perm.code} className="hover:bg-slate-800/30">
                  <td className="px-4 py-2.5">
                    <div className="font-mono text-soc-accent">{perm.code}</div>
                    <div className="text-[11px] text-slate-500">{perm.description}</div>
                  </td>
                  {roles.map((role) => {
                    const assigned = role.permissions.includes(perm.code);
                    return (
                      <td key={`${role.id}-${perm.code}`} className="px-4 py-2.5 text-center">
                        <input
                          type="checkbox"
                          aria-label={`${role.name} ${perm.code}`}
                          checked={assigned}
                          onChange={() => handleToggleRolePerm(role, perm.code)}
                        />
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
};
