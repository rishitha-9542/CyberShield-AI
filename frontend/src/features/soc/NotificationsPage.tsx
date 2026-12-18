import React, { useEffect, useState } from "react";
import {
  exportNotificationsApi,
  fetchNotificationPreferences,
  fetchNotifications,
  markAllNotificationsReadApi,
  markNotificationReadApi,
  updateNotificationPreferencesApi,
} from "../../api/soc";
import type { NotificationItem, NotificationPrefs } from "../../types/soc";

export const NotificationsPage: React.FC = () => {
  const [notifications, setNotifications] = useState<NotificationItem[]>([]);
  const [unreadCount, setUnreadCount] = useState(0);
  const [prefs, setPrefs] = useState<NotificationPrefs | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = async () => {
    setLoading(true);
    setError(null);
    try {
      const [nRes, pRes] = await Promise.all([
        fetchNotifications(),
        fetchNotificationPreferences(),
      ]);
      if (nRes.success && nRes.data) {
        setNotifications(nRes.data.notifications);
        setUnreadCount(nRes.data.unread_count);
      }
      if (pRes.success && pRes.data) setPrefs(pRes.data.preferences);
    } catch {
      setError("Failed to load notifications.");
    } finally {
      setLoading(false);
    }
  };

  useEffect(() => {
    load();
  }, []);

  const handleMarkRead = async (id: number) => {
    await markNotificationReadApi(id);
    await load();
  };

  const handleMarkAll = async () => {
    await markAllNotificationsReadApi();
    await load();
  };

  const handleExport = async (format: "csv" | "json") => {
    setError(null);
    try {
      const blob = await exportNotificationsApi({ format });
      const url = window.URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `notifications.${format}`;
      link.click();
      window.URL.revokeObjectURL(url);
    } catch {
      setError(`Failed to export notifications as ${format.toUpperCase()}.`);
    }
  };

  const togglePref = async (key: keyof Omit<NotificationPrefs, "user_id">) => {
    if (!prefs) return;
    const res = await updateNotificationPreferencesApi({ [key]: !prefs[key] });
    if (res.success && res.data) setPrefs(res.data.preferences);
  };

  return (
    <div className="space-y-6">
      <header className="flex justify-between items-center">
        <div>
          <h2 className="text-2xl font-semibold text-white">
            Notifications Center ({unreadCount} Unread)
          </h2>
          <p className="text-sm text-slate-400">
            In-app alerts for incident assignments, status changes, and SLA breaches.
          </p>
        </div>
        <div className="flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => handleExport("csv")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-1.5 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export CSV
          </button>
          <button
            type="button"
            onClick={() => handleExport("json")}
            className="rounded-lg border border-soc-border bg-soc-panel px-3 py-1.5 text-xs font-semibold text-slate-200 hover:text-white"
          >
            Export JSON
          </button>
          <button
            onClick={handleMarkAll}
            className="rounded-lg border border-soc-border px-3 py-1.5 text-xs text-slate-200 hover:bg-slate-800"
          >
            Mark All Read
          </button>
        </div>
      </header>

      {error && <p className="text-sm text-red-300">{error}</p>}

      <div className="rounded-xl border border-soc-border bg-soc-panel p-5">
        {loading ? (
          <p className="text-sm text-slate-400">Loading notifications...</p>
        ) : notifications.length === 0 ? (
          <p className="text-sm text-slate-400">No notifications.</p>
        ) : (
          <div className="space-y-3">
            {notifications.map((n) => (
              <div
                key={n.id}
                className={`flex justify-between items-start rounded-lg border p-3 ${
                  n.is_read
                    ? "border-soc-border/50 bg-soc-bg/40 text-slate-400"
                    : "border-soc-accent/40 bg-soc-bg text-white"
                }`}
              >
                <div>
                  <div className="text-sm font-semibold">{n.title}</div>
                  <p className="text-xs mt-1">{n.message}</p>
                </div>
                {!n.is_read && (
                  <button
                    onClick={() => handleMarkRead(n.id)}
                    className="rounded border border-soc-border px-2 py-1 text-xs hover:bg-slate-800"
                  >
                    Mark Read
                  </button>
                )}
              </div>
            ))}
          </div>
        )}
      </div>

      {prefs && (
        <div className="rounded-xl border border-soc-border bg-soc-panel p-5 space-y-2">
          <h3 className="text-sm font-semibold text-white">Notification Preferences</h3>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs text-slate-300">
            {(
              [
                ["in_app_enabled", "In-App Notifications"],
                ["notify_on_critical", "Critical / High Incidents"],
                ["notify_on_assignment", "Assignments"],
                ["notify_on_status_change", "Status Changes"],
                ["notify_on_comments", "Comments & Notes"],
                ["notify_on_sla_breach", "SLA Breaches"],
              ] as const
            ).map(([key, label]) => (
              <label key={key} className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={prefs[key]}
                  onChange={() => togglePref(key)}
                />
                <span>{label}</span>
              </label>
            ))}
          </div>
        </div>
      )}
    </div>
  );
};
