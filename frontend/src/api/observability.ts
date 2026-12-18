import { apiClient } from "./client";

export interface ObservabilityMetrics {
  api: {
    requests_total: number;
    errors_4xx_total: number;
    errors_5xx_total: number;
    avg_latency_ms: number;
    p95_latency_ms: number;
  };
  database: { status: string; latency_ms?: number };
  redis: { status: string; latency_ms?: number };
  workers: {
    broker_reachable: boolean;
    workers_responding: number;
    beat_schedule: string[];
    task_runs: { completed: number; retrying: number; dead_letter: number };
  };
  ingestion: {
    total_events: number;
    events_last_24h: number;
    total_batches: number;
  };
  ml: {
    model_versions: number;
    anomaly_evaluations: number;
  };
  integrations: {
    total: number;
    healthy: number;
  };
}

export interface TaskRunItem {
  id: number;
  task_name: string;
  idempotency_key: string | null;
  status: string;
  attempts: number;
  max_retries: number;
  error_message: string | null;
  completed_at: string | null;
}

export async function fetchObservabilityMetrics(): Promise<ObservabilityMetrics> {
  const res = await apiClient.get("/observability/metrics");
  return res.data.data;
}

export async function fetchBackgroundTaskRuns(): Promise<{ items: TaskRunItem[] }> {
  const res = await apiClient.get("/integrations/tasks/runs");
  return res.data.data;
}
