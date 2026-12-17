export interface ApiError {
  code: string;
  message: string;
  details: Record<string, unknown>;
}

export interface PaginationMeta {
  page: number;
  per_page: number;
  total: number;
}

export interface ApiResponse<T> {
  success: boolean;
  data: T | null;
  meta?: PaginationMeta | null;
  error: ApiError | null;
}

export interface HealthStatus {
  service: string;
  status: "healthy" | "degraded";
  timestamp: string;
  dependencies: Record<string, string>;
}
