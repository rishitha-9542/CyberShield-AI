import { apiClient } from "./client";
import type { ApiResponse } from "../types/api";
import type {
  AuditLogEntry,
  AuthUser,
  LoginResponseData,
  MfaEnrollmentData,
  RoleSummary,
} from "../types/auth";

export function setAuthTokenHeader(token: string | null): void {
  if (token) {
    apiClient.defaults.headers.common["Authorization"] = `Bearer ${token}`;
  } else {
    delete apiClient.defaults.headers.common["Authorization"];
  }
}

export async function registerAccount(payload: {
  email: string;
  username: string;
  full_name: string;
  password: string;
}): Promise<ApiResponse<{ user: AuthUser }>> {
  const res = await apiClient.post<ApiResponse<{ user: AuthUser }>>("/auth/register", payload);
  return res.data;
}

export async function loginAccount(payload: {
  email: string;
  password: string;
  totp_code?: string;
}): Promise<ApiResponse<LoginResponseData>> {
  const res = await apiClient.post<ApiResponse<LoginResponseData>>("/auth/login", payload);
  return res.data;
}

export async function submitMfaChallenge(payload: {
  mfa_token: string;
  totp_code?: string;
  recovery_code?: string;
}): Promise<ApiResponse<LoginResponseData>> {
  const res = await apiClient.post<ApiResponse<LoginResponseData>>("/auth/mfa/challenge", payload);
  return res.data;
}

export async function refreshAuthSession(
  refreshToken: string
): Promise<ApiResponse<LoginResponseData>> {
  const res = await apiClient.post<ApiResponse<LoginResponseData>>("/auth/refresh", {
    refresh_token: refreshToken,
  });
  return res.data;
}

export async function logoutAccount(refreshToken: string | null): Promise<void> {
  await apiClient.post("/auth/logout", { refresh_token: refreshToken });
}

export async function fetchCurrentUser(): Promise<ApiResponse<{ user: AuthUser }>> {
  const res = await apiClient.get<ApiResponse<{ user: AuthUser }>>("/users/me");
  return res.data;
}

export async function enrollMfa(): Promise<ApiResponse<MfaEnrollmentData>> {
  const res = await apiClient.post<ApiResponse<MfaEnrollmentData>>("/auth/mfa/enroll");
  return res.data;
}

export async function verifyMfa(totpCode: string): Promise<ApiResponse<{ mfa_enabled: boolean }>> {
  const res = await apiClient.post<ApiResponse<{ mfa_enabled: boolean }>>("/auth/mfa/verify", {
    totp_code: totpCode,
  });
  return res.data;
}

export async function disableMfa(payload: {
  password: string;
  totp_code?: string;
  recovery_code?: string;
}): Promise<ApiResponse<{ mfa_enabled: boolean }>> {
  const res = await apiClient.post<ApiResponse<{ mfa_enabled: boolean }>>(
    "/auth/mfa/disable",
    payload
  );
  return res.data;
}

export async function fetchUsers(page = 1): Promise<ApiResponse<{ users: AuthUser[] }>> {
  const res = await apiClient.get<ApiResponse<{ users: AuthUser[] }>>(`/users?page=${page}`);
  return res.data;
}

export async function updateUserAdmin(
  userId: number,
  payload: { is_active?: boolean; roles?: string[]; full_name?: string }
): Promise<ApiResponse<{ user: AuthUser }>> {
  const res = await apiClient.patch<ApiResponse<{ user: AuthUser }>>(`/users/${userId}`, payload);
  return res.data;
}

export async function fetchRoles(): Promise<ApiResponse<{ roles: RoleSummary[] }>> {
  const res = await apiClient.get<ApiResponse<{ roles: RoleSummary[] }>>("/roles");
  return res.data;
}

export async function fetchAuditLogs(page = 1): Promise<ApiResponse<{ logs: AuditLogEntry[] }>> {
  const res = await apiClient.get<ApiResponse<{ logs: AuditLogEntry[] }>>(
    `/audit/logs?page=${page}`
  );
  return res.data;
}

export async function exportUsersApi(params: { format: "csv" | "json" }): Promise<Blob> {
  const res = await apiClient.get("/users/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}
