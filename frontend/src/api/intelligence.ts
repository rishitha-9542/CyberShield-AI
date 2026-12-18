import { apiClient } from "./client";
import type { ApiResponse } from "../types/api";
import type {
  AIProviderItem,
  AIMessageItem,
  AnomalyResultItem,
  CorrelationGroupItem,
  MLModelItem,
  ThreatFeedItem,
  ThreatIocItem,
  ThreatMatchItem,
} from "../types/intelligence";

export async function fetchMLModels(): Promise<ApiResponse<{ models: MLModelItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ models: MLModelItem[] }>>("/ml/models");
  return res.data;
}

export async function trainMLModelApi(contamination = 0.05): Promise<void> {
  await apiClient.post("/ml/train", { contamination });
}

export async function inferMLModelApi(): Promise<void> {
  await apiClient.post("/ml/infer", {});
}

export async function fetchAnomalies(): Promise<ApiResponse<{ anomalies: AnomalyResultItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ anomalies: AnomalyResultItem[] }>>("/ml/anomalies");
  return res.data;
}

export async function fetchAnomalyTrends(): Promise<
  ApiResponse<{
    total_evaluated: number;
    total_anomalies: number;
    trends: Array<{ hour: string; total: number; anomalies: number }>;
  }>
> {
  const res = await apiClient.get("/ml/trends");
  return res.data;
}

export async function fetchThreatFeeds(): Promise<ApiResponse<{ feeds: ThreatFeedItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ feeds: ThreatFeedItem[] }>>("/threat-intel/feeds");
  return res.data;
}

export async function fetchThreatIocs(): Promise<ApiResponse<{ iocs: ThreatIocItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ iocs: ThreatIocItem[] }>>("/threat-intel/iocs");
  return res.data;
}

export async function createThreatIocApi(payload: {
  ioc_type: string;
  value: string;
  severity: string;
  confidence: number;
}): Promise<ApiResponse<{ ioc: ThreatIocItem }>> {
  const res = await apiClient.post<ApiResponse<{ ioc: ThreatIocItem }>>(
    "/threat-intel/iocs",
    payload
  );
  return res.data;
}

export async function runThreatMatchApi(): Promise<void> {
  await apiClient.post("/threat-intel/match", {});
}

export async function fetchThreatMatches(): Promise<ApiResponse<{ matches: ThreatMatchItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ matches: ThreatMatchItem[] }>>(
    "/threat-intel/matches"
  );
  return res.data;
}

export async function runCorrelationApi(): Promise<void> {
  await apiClient.post("/correlation/run", { window_hours: 24 });
}

export async function fetchCorrelationGroups(): Promise<
  ApiResponse<{ groups: CorrelationGroupItem[] }>
> {
  const res = await apiClient.get<ApiResponse<{ groups: CorrelationGroupItem[] }>>(
    "/correlation/groups"
  );
  return res.data;
}

export async function fetchAIProviders(): Promise<ApiResponse<{ providers: AIProviderItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ providers: AIProviderItem[] }>>("/ai/providers");
  return res.data;
}

export async function sendAIChatApi(payload: {
  prompt: string;
  session_id?: number;
  incident_id?: number;
}): Promise<ApiResponse<{ session_id: number; message: AIMessageItem }>> {
  const res = await apiClient.post<ApiResponse<{ session_id: number; message: AIMessageItem }>>(
    "/ai/assistant/chat",
    payload
  );
  return res.data;
}

export async function summarizeIncidentAIApi(
  incidentId: number
): Promise<ApiResponse<{ summary: string; evidences: Array<{ evidence_type: string; reference_id: number }> }>> {
  const res = await apiClient.post(`/ai/assistant/summarize-incident/${incidentId}`);
  return res.data;
}

export async function lookupThreatIocApi(value: string): Promise<
  ApiResponse<{
    query: string;
    matched: boolean;
    indicators: ThreatIocItem[];
    recent_matches: ThreatMatchItem[];
  }>
> {
  const res = await apiClient.get("/threat-intel/lookup", { params: { value } });
  return res.data;
}

export async function expireStaleIocsApi(): Promise<ApiResponse<{ expired_count: number }>> {
  const res = await apiClient.post("/threat-intel/iocs/expire");
  return res.data;
}

export async function exportThreatIocsApi(params: {
  format: "csv" | "json";
  ioc_type?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/threat-intel/iocs/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportMlAnomaliesApi(params: {
  format: "csv" | "json";
  only_anomalies?: boolean;
}): Promise<Blob> {
  const res = await apiClient.get("/ml/anomalies/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportCorrelationGroupsApi(params: {
  format: "csv" | "json";
}): Promise<Blob> {
  const res = await apiClient.get("/correlation/groups/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}
