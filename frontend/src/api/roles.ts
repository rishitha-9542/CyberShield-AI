import { apiClient } from "./client";

export interface RoleItem {
  id: number;
  name: string;
  description: string;
  is_system: boolean;
  permissions: string[];
}

export interface PermissionItem {
  id: number;
  code: string;
  description: string;
}

export interface RolesResponse {
  roles: RoleItem[];
  permissions: PermissionItem[];
}

export async function fetchRolesAndPermissions(): Promise<RolesResponse> {
  const res = await apiClient.get("/roles");
  return {
    roles: res.data?.data?.roles ?? [],
    permissions: res.data?.data?.permissions ?? [],
  };
}

export async function createRole(payload: {
  name: string;
  description: string;
  permissions: string[];
}): Promise<RoleItem> {
  const res = await apiClient.post("/roles", payload);
  return res.data?.data?.role;
}

export async function updateRolePermissions(
  roleId: number,
  permissions: string[]
): Promise<RoleItem> {
  const res = await apiClient.patch(`/roles/${roleId}/permissions`, {
    permissions,
  });
  return res.data?.data?.role;
}
