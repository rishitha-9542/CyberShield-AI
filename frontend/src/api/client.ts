import axios from "axios";
import type { ApiResponse, HealthStatus } from "../types/api";

const API_BASE_URL =
  (typeof process !== "undefined" && process.env?.VITE_API_BASE_URL) ||
  "http://localhost:5000/api/v1";

export const apiClient = axios.create({
  baseURL: API_BASE_URL,
  withCredentials: true,
  headers: {
    "Content-Type": "application/json",
  },
});

export async function fetchHealthStatus(): Promise<ApiResponse<HealthStatus>> {
  const response = await apiClient.get<ApiResponse<HealthStatus>>("/health");
  return response.data;
}
