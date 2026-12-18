import { apiClient } from "./client";

export interface AuditLogEntry {
  id: number;
  actor_id: number | null;
  actor_email: string | null;
  actor_ip: string | null;
  event_type: string;
  outcome: string;
  resource_type: string | null;
  resource_id: string | null;
  details: Record<string, unknown>;
  created_at: string | null;
}

export interface AuditLogResponse {
  logs: AuditLogEntry[];
  meta: {
    page: number;
    per_page: number;
    total: number;
  };
}

export async function fetchAuditLogs(params: {
  page?: number;
  per_page?: number;
  event_type?: string;
}): Promise<AuditLogResponse> {
  const res = await apiClient.get("/audit/logs", { params });
  return {
    logs: res.data?.data?.logs ?? [],
    meta: res.data?.meta ?? { page: 1, per_page: 25, total: 0 },
  };
}

export async function exportAuditLogsApi(params: {
  format: "csv" | "json";
  event_type?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/audit/logs/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}
