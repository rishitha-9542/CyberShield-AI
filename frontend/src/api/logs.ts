import { apiClient } from "./client";
import type { ApiResponse } from "../types/api";
import type {
  IngestionBatch,
  IngestionStats,
  LogSource,
  ParserType,
  ParsingErrorItem,
  SecurityEventItem,
  SourceType,
} from "../types/logs";

export async function fetchLogSources(page = 1): Promise<ApiResponse<{ sources: LogSource[] }>> {
  const res = await apiClient.get<ApiResponse<{ sources: LogSource[] }>>(`/sources?page=${page}`);
  return res.data;
}

export async function createLogSourceApi(payload: {
  name: string;
  source_type: SourceType;
  parser_type: ParserType;
  description: string;
}): Promise<ApiResponse<{ source: LogSource }>> {
  const res = await apiClient.post<ApiResponse<{ source: LogSource }>>("/sources", payload);
  return res.data;
}

export async function deactivateLogSourceApi(
  sourceId: number
): Promise<ApiResponse<{ source: LogSource }>> {
  const res = await apiClient.delete<ApiResponse<{ source: LogSource }>>(`/sources/${sourceId}`);
  return res.data;
}

export async function uploadLogFileApi(
  sourceId: number,
  file: File
): Promise<ApiResponse<{ batch: IngestionBatch; idempotent_replay: boolean }>> {
  const form = new FormData();
  form.append("source_id", String(sourceId));
  form.append("file", file);
  const res = await apiClient.post<ApiResponse<{ batch: IngestionBatch; idempotent_replay: boolean }>>(
    "/logs/upload",
    form,
    { headers: { "Content-Type": "multipart/form-data" } }
  );
  return res.data;
}

export async function fetchBatches(page = 1): Promise<ApiResponse<{ batches: IngestionBatch[] }>> {
  const res = await apiClient.get<ApiResponse<{ batches: IngestionBatch[] }>>(
    `/logs/batches?page=${page}`
  );
  return res.data;
}

export async function retryBatchApi(
  batchId: number
): Promise<ApiResponse<{ batch: IngestionBatch }>> {
  const res = await apiClient.post<ApiResponse<{ batch: IngestionBatch }>>(
    `/logs/batches/${batchId}/retry`
  );
  return res.data;
}

export async function fetchBatchErrors(
  batchId: number
): Promise<ApiResponse<{ errors: ParsingErrorItem[] }>> {
  const res = await apiClient.get<ApiResponse<{ errors: ParsingErrorItem[] }>>(
    `/logs/batches/${batchId}/errors`
  );
  return res.data;
}

export async function fetchIngestionStats(): Promise<ApiResponse<IngestionStats>> {
  const res = await apiClient.get<ApiResponse<IngestionStats>>("/logs/stats");
  return res.data;
}

export async function fetchSecurityEvents(params: {
  page?: number;
  severity?: string;
  q?: string;
  source_id?: string;
}): Promise<ApiResponse<{ events: SecurityEventItem[] }>> {
  const search = new URLSearchParams();
  if (params.page) search.set("page", String(params.page));
  if (params.severity) search.set("severity", params.severity);
  if (params.q) search.set("q", params.q);
  if (params.source_id) search.set("source_id", params.source_id);
  const res = await apiClient.get<ApiResponse<{ events: SecurityEventItem[] }>>(
    `/logs?${search.toString()}`
  );
  return res.data;
}

export async function fetchSecurityEventDetail(
  eventId: number
): Promise<ApiResponse<{ event: SecurityEventItem }>> {
  const res = await apiClient.get<ApiResponse<{ event: SecurityEventItem }>>(`/logs/${eventId}`);
  return res.data;
}

export async function exportSecurityEventsApi(params: {
  format: "csv" | "json";
  severity?: string;
  q?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/logs/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportLogSourcesApi(params: {
  format: "csv" | "json";
}): Promise<Blob> {
  const res = await apiClient.get("/sources/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportBatchesApi(params: {
  format: "csv" | "json";
}): Promise<Blob> {
  const res = await apiClient.get("/logs/batches/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}
