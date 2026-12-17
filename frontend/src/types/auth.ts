export type RoleName = "admin" | "security_engineer" | "security_analyst" | "viewer" | string;

export interface AuthUser {
  id: number;
  email: string;
  username: string;
  full_name: string;
  is_active: boolean;
  mfa_enabled: boolean;
  roles: RoleName[];
  permissions: string[];
  last_login_at: string | null;
  created_at: string | null;
}

export interface LoginResponseData {
  mfa_required: boolean;
  mfa_token?: string;
  access_token?: string;
  refresh_token?: string;
  expires_in?: number;
  user?: AuthUser;
}

export interface MfaEnrollmentData {
  secret: string;
  provisioning_uri: string;
  recovery_codes: string[];
}

export interface RoleSummary {
  id: number;
  name: string;
  description: string;
  is_system: boolean;
  permissions: string[];
}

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
