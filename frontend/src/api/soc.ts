import { apiClient } from "./client";
import type { ApiResponse } from "../types/api";
import type {
  InvestigationEvidenceItem,
  InvestigationFindingItem,
  InvestigationItem,
  NotificationItem,
  NotificationPrefs,
  SecurityCaseItem,
  SecurityIncident,
  SlaOverviewData,
  SlaTrackingItem,
  SocOperationsOverview,
} from "../types/soc";

export async function fetchSocOverview(): Promise<ApiResponse<SocOperationsOverview>> {
  const res = await apiClient.get<ApiResponse<SocOperationsOverview>>("/incidents/overview");
  return res.data;
}

export async function fetchIncidents(params?: {
  status?: string;
  severity?: string;
  q?: string;
}): Promise<ApiResponse<{ incidents: SecurityIncident[] }>> {
  const search = new URLSearchParams();
  if (params?.status) search.set("status", params.status);
  if (params?.severity) search.set("severity", params.severity);
  if (params?.q) search.set("q", params.q);
  const res = await apiClient.get<ApiResponse<{ incidents: SecurityIncident[] }>>(
    `/incidents?${search.toString()}`
  );
  return res.data;
}

export async function exportIncidentsApi(params: {
  format: "csv" | "json";
  status?: string;
  severity?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/incidents/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportCasesApi(params: {
  format: "csv" | "json";
  status?: string;
  severity?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/cases/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportInvestigationsApi(params: {
  format: "csv" | "json";
  incident_id?: number;
}): Promise<Blob> {
  const res = await apiClient.get("/investigations/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportNotificationsApi(params: {
  format: "csv" | "json";
  unread_only?: boolean;
}): Promise<Blob> {
  const res = await apiClient.get("/notifications/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function createIncidentApi(
  payload: Record<string, unknown>
): Promise<ApiResponse<{ incident: SecurityIncident }>> {
  const res = await apiClient.post<ApiResponse<{ incident: SecurityIncident }>>(
    "/incidents",
    payload
  );
  return res.data;
}

export async function updateIncidentStatusApi(
  incidentId: number,
  status: string,
  resolutionSummary?: string
): Promise<ApiResponse<{ incident: SecurityIncident }>> {
  const res = await apiClient.patch<ApiResponse<{ incident: SecurityIncident }>>(
    `/incidents/${incidentId}/status`,
    { status, resolution_summary: resolutionSummary }
  );
  return res.data;
}

export async function addIncidentNoteApi(
  incidentId: number,
  content: string,
  isInternal = false
): Promise<void> {
  await apiClient.post(`/incidents/${incidentId}/notes`, { content, is_internal: isInternal });
}

export async function fetchInvestigations(): Promise<
  ApiResponse<{ investigations: InvestigationItem[] }>
> {
  const res = await apiClient.get<ApiResponse<{ investigations: InvestigationItem[] }>>(
    "/investigations"
  );
  return res.data;
}

export async function createInvestigationApi(
  payload: Record<string, unknown>
): Promise<ApiResponse<{ investigation: InvestigationItem }>> {
  const res = await apiClient.post<ApiResponse<{ investigation: InvestigationItem }>>(
    "/investigations",
    payload
  );
  return res.data;
}

export async function fetchInvestigationDetail(id: number): Promise<
  ApiResponse<{
    investigation: InvestigationItem;
    findings: InvestigationFindingItem[];
    evidence: InvestigationEvidenceItem[];
    notes: Array<{ id: number; author_email: string | null; content: string; is_internal: boolean }>;
  }>
> {
  const res = await apiClient.get(`/investigations/${id}`);
  return res.data;
}

export async function addFindingApi(
  investigationId: number,
  payload: Record<string, unknown>
): Promise<void> {
  await apiClient.post(`/investigations/${investigationId}/findings`, payload);
}

export async function fetchCases(): Promise<ApiResponse<{ cases: SecurityCaseItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ cases: SecurityCaseItem[] }>>("/cases");
  return res.data;
}

export async function createCaseApi(
  payload: Record<string, unknown>
): Promise<ApiResponse<{ case: SecurityCaseItem }>> {
  const res = await apiClient.post<ApiResponse<{ case: SecurityCaseItem }>>("/cases", payload);
  return res.data;
}

export async function updateCaseStatusApi(
  caseId: number,
  status: string,
  finalSummary?: string
): Promise<ApiResponse<{ case: SecurityCaseItem }>> {
  const res = await apiClient.patch<ApiResponse<{ case: SecurityCaseItem }>>(
    `/cases/${caseId}/status`,
    { status, final_summary: finalSummary }
  );
  return res.data;
}

export async function fetchNotifications(): Promise<
  ApiResponse<{ notifications: NotificationItem[]; unread_count: number }>
> {
  const res = await apiClient.get<
    ApiResponse<{ notifications: NotificationItem[]; unread_count: number }>
  >("/notifications");
  return res.data;
}

export async function markNotificationReadApi(id: number): Promise<void> {
  await apiClient.patch(`/notifications/${id}/read`);
}

export async function markAllNotificationsReadApi(): Promise<void> {
  await apiClient.post("/notifications/read-all");
}

export async function fetchNotificationPreferences(): Promise<
  ApiResponse<{ preferences: NotificationPrefs }>
> {
  const res = await apiClient.get<ApiResponse<{ preferences: NotificationPrefs }>>(
    "/notifications/preferences"
  );
  return res.data;
}

export async function updateNotificationPreferencesApi(
  payload: Partial<NotificationPrefs>
): Promise<ApiResponse<{ preferences: NotificationPrefs }>> {
  const res = await apiClient.patch<ApiResponse<{ preferences: NotificationPrefs }>>(
    "/notifications/preferences",
    payload
  );
  return res.data;
}

export async function fetchSlaOverview(): Promise<ApiResponse<SlaOverviewData>> {
  const res = await apiClient.get<ApiResponse<SlaOverviewData>>("/sla/overview");
  return res.data;
}

export async function fetchSlaTracking(): Promise<ApiResponse<{ tracking: SlaTrackingItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ tracking: SlaTrackingItem[] }>>("/sla/tracking");
  return res.data;
}
