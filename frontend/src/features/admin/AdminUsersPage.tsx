import React, { useEffect, useState } from "react";
import {
  exportUsersApi,
  fetchAuditLogs,
  fetchRoles,
  fetchUsers,
  updateUserAdmin,
} from "../../api/auth";
import type { AuditLogEntry, AuthUser, RoleSummary } from "../../types/auth";

export const AdminUsersPage: React.FC = () => {
  const [users, setUsers] = useState<AuthUser[]>([]);
  const [roles, setRoles] = useState<RoleSummary[]>([]);
  const [auditLogs, setAuditLogs] = useState<AuditLogEntry[]>([]);

  const loadData = async () => {
    const [uRes, rRes, aRes] = await Promise.all([
      fetchUsers(),
      fetchRoles(),
      fetchAuditLogs(),
    ]);
    if (uRes.success && uRes.data) setUsers(uRes.data.users);
    if (rRes.success && rRes.data) setRoles(rRes.data.roles);
    if (aRes.success && aRes.data) setAuditLogs(aRes.data.logs);
  };

  useEffect(() => {
    loadData();
  }, []);

  const toggleActive = async (target: AuthUser) => {
    await updateUserAdmin(target.id, { is_active: !target.is_active });
    await loadData();
  };

  const handleExport = async (format: "csv" | "json") => {
    const blob = await exportUsersApi({ format });
    const url = window.URL.createObjectURL(blob);
    const link = document.createElement("a");
    link.href = url;
    link.download = `users.${format}`;
    link.click();
    window.URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-soc-border bg-soc-panel p-6">
        <div className="flex flex-wrap items-center justify-between gap-4 mb-4">
          <h2 className="text-xl font-semibold text-white">User & RBAC Administration</h2>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => handleExport("csv")}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-1.5 text-xs font-semibold text-slate-200 hover:text-white"
            >
              Export CSV
            </button>
            <button
              type="button"
              onClick={() => handleExport("json")}
              className="rounded-lg border border-soc-border bg-soc-bg px-3 py-1.5 text-xs font-semibold text-slate-200 hover:text-white"
            >
              Export JSON
            </button>
          </div>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full text-left text-sm">
            <thead className="border-b border-soc-border text-xs uppercase text-slate-400">
              <tr>
                <th className="py-2 pr-4">Username</th>
                <th className="py-2 pr-4">Email</th>
                <th className="py-2 pr-4">Roles</th>
                <th className="py-2 pr-4">MFA</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-soc-border">
              {users.map((u) => (
                <tr key={u.id}>
                  <td className="py-2 pr-4 text-white">{u.username}</td>
                  <td className="py-2 pr-4 text-slate-300">{u.email}</td>
                  <td className="py-2 pr-4 text-soc-accent">{u.roles.join(", ")}</td>
                  <td className="py-2 pr-4">{u.mfa_enabled ? "Enabled" : "Off"}</td>
                  <td className="py-2 pr-4">{u.is_active ? "Active" : "Disabled"}</td>
                  <td className="py-2">
                    <button
                      onClick={() => toggleActive(u)}
                      className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                    >
                      {u.is_active ? "Disable" : "Enable"}
                    </button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
        <p className="mt-4 text-xs text-slate-400">
          Configured Roles: {roles.map((r) => r.name).join(" • ")}
        </p>
      </div>

      <div className="rounded-xl border border-soc-border bg-soc-panel p-6">
        <h3 className="text-lg font-semibold text-white mb-3">Recent Security Audit Events</h3>
        <div className="space-y-2 text-xs">
          {auditLogs.slice(0, 10).map((log) => (
            <div
              key={log.id}
              className="flex justify-between border-b border-soc-border/60 pb-2 text-slate-300"
            >
              <span>
                <strong className="text-soc-accent">{log.event_type}</strong> ({log.outcome}) —{" "}
                {log.actor_email || "anonymous"}
              </span>
              <span className="text-slate-500">{log.created_at}</span>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
