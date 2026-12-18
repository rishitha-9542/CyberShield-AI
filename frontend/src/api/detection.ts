import { apiClient } from "./client";
import type { ApiResponse } from "../types/api";
import type {
  AlertHistoryItem,
  AlertItem,
  AlertNoteItem,
  AlertStatus,
  DetectionResultItem,
  DetectionRule,
  MonitoringDashboardData,
  RiskAssessmentItem,
} from "../types/detection";

export async function fetchMonitoringDashboard(): Promise<ApiResponse<MonitoringDashboardData>> {
  const res = await apiClient.get<ApiResponse<MonitoringDashboardData>>("/monitoring/dashboard");
  return res.data;
}

export async function fetchRiskAssessments(
  page = 1
): Promise<ApiResponse<{ assessments: RiskAssessmentItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ assessments: RiskAssessmentItem[] }>>(
    `/monitoring/risk?page=${page}`
  );
  return res.data;
}

export async function fetchRules(page = 1): Promise<ApiResponse<{ rules: DetectionRule[] }>> {
  const res = await apiClient.get<ApiResponse<{ rules: DetectionRule[] }>>(`/rules?page=${page}`);
  return res.data;
}

export async function simulateRuleApi(
  condition_json: Record<string, unknown>,
  limit = 100
): Promise<
  ApiResponse<{
    dry_run: boolean;
    evaluated_count: number;
    matched_count: number;
    matched_events: Array<Record<string, unknown>>;
  }>
> {
  const res = await apiClient.post("/rules/simulate", { condition_json, limit });
  return res.data;
}

export async function fetchMitreCoverageApi(): Promise<
  ApiResponse<{
    total_rules: number;
    enabled_rules: number;
    tactics: Array<{
      tactic: string;
      total_rules: number;
      enabled_rules: number;
      techniques: string[];
    }>;
  }>
> {
  const res = await apiClient.get("/rules/mitre-coverage");
  return res.data;
}

export async function createRuleApi(
  payload: Record<string, unknown>
): Promise<ApiResponse<{ rule: DetectionRule }>> {
  const res = await apiClient.post<ApiResponse<{ rule: DetectionRule }>>("/rules", payload);
  return res.data;
}

export async function updateRuleApi(
  ruleId: number,
  payload: Record<string, unknown>
): Promise<ApiResponse<{ rule: DetectionRule }>> {
  const res = await apiClient.patch<ApiResponse<{ rule: DetectionRule }>>(
    `/rules/${ruleId}`,
    payload
  );
  return res.data;
}

export async function deleteRuleApi(ruleId: number): Promise<void> {
  await apiClient.delete(`/rules/${ruleId}`);
}

export async function fetchDetectionResults(
  page = 1
): Promise<ApiResponse<{ results: DetectionResultItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ results: DetectionResultItem[] }>>(
    `/rules/results?page=${page}`
  );
  return res.data;
}

export async function fetchAlerts(params: {
  page?: number;
  severity?: string;
  status?: string;
  q?: string;
}): Promise<ApiResponse<{ alerts: AlertItem[] }>> {
  const search = new URLSearchParams();
  if (params.page) search.set("page", String(params.page));
  if (params.severity) search.set("severity", params.severity);
  if (params.status) search.set("status", params.status);
  if (params.q) search.set("q", params.q);
  const res = await apiClient.get<ApiResponse<{ alerts: AlertItem[] }>>(
    `/alerts?${search.toString()}`
  );
  return res.data;
}

export async function fetchAlertDetail(alertId: number): Promise<
  ApiResponse<{
    alert: AlertItem;
    notes: AlertNoteItem[];
    history: AlertHistoryItem[];
  }>
> {
  const res = await apiClient.get<
    ApiResponse<{ alert: AlertItem; notes: AlertNoteItem[]; history: AlertHistoryItem[] }>
  >(`/alerts/${alertId}`);
  return res.data;
}

export async function bulkUpdateAlertStatusApi(
  alertIds: number[],
  status: AlertStatus,
  resolutionNotes?: string
): Promise<ApiResponse<{ updated_count: number; updated_ids: number[] }>> {
  const res = await apiClient.post<ApiResponse<{ updated_count: number; updated_ids: number[] }>>(
    "/alerts/bulk-status",
    {
      alert_ids: alertIds,
      status,
      resolution_notes: resolutionNotes,
    }
  );
  return res.data;
}

export async function exportAlertsApi(params: {
  format: "csv" | "json";
  severity?: string;
  status?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/alerts/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportRulesApi(params: {
  format: "csv" | "json";
  category?: string;
  severity?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/rules/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportDetectionResultsApi(params: {
  format: "csv" | "json";
  rule_id?: number;
}): Promise<Blob> {
  const res = await apiClient.get("/rules/results/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function updateAlertStatusApi(
  alertId: number,
  status: AlertStatus,
  resolutionNotes?: string
): Promise<ApiResponse<{ alert: AlertItem }>> {
  const res = await apiClient.patch<ApiResponse<{ alert: AlertItem }>>(
    `/alerts/${alertId}/status`,
    { status, resolution_notes: resolutionNotes }
  );
  return res.data;
}

export async function assignAlertApi(
  alertId: number,
  assignedTo: number | null
): Promise<ApiResponse<{ alert: AlertItem }>> {
  const res = await apiClient.patch<ApiResponse<{ alert: AlertItem }>>(
    `/alerts/${alertId}/assign`,
    { assigned_to: assignedTo }
  );
  return res.data;
}

export async function addAlertNoteApi(
  alertId: number,
  content: string
): Promise<ApiResponse<{ note: AlertNoteItem }>> {
  const res = await apiClient.post<ApiResponse<{ note: AlertNoteItem }>>(
    `/alerts/${alertId}/notes`,
    { content }
  );
  return res.data;
}
