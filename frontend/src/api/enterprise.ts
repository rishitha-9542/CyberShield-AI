import { apiClient } from "./client";

export interface VulnerabilityItem {
  id: number;
  cve_id: string | null;
  title: string;
  description: string;
  cvss_score: number | null;
  severity: string;
  status: string;
  source: string;
  priority_score: number;
  remediation_recommendation: string;
  affected_asset_count: number;
  discovered_at: string | null;
}

export interface RemediationTaskItem {
  id: number;
  title: string;
  description: string;
  vulnerability_id: number | null;
  asset_identifier: string | null;
  priority: string;
  status: string;
  due_date: string | null;
  is_overdue: boolean;
  verification_evidence: string | null;
}

export interface AssetRiskItem {
  id: number;
  asset_identifier: string;
  asset_type: string;
  criticality: string;
  risk_score: number;
  risk_level: string;
  open_vulnerabilities_count: number;
  open_alerts_count: number;
  open_incidents_count: number;
  ml_anomaly_count: number;
  ti_match_count: number;
  risk_trend: Array<{ timestamp: string; risk_score: number }>;
}

export interface ComplianceFrameworkScore {
  framework_id: number;
  code: string;
  name: string;
  version: string;
  total_controls: number;
  applicable_controls: number;
  readiness_score_percent: number;
  configured_controls_count: number;
  automated_verified_controls_count: number;
  open_gaps_count: number;
  methodology: string;
  disclaimer: string;
}

export interface EnterpriseReportItem {
  id: number;
  title: string;
  report_type: string;
  generated_at: string;
  status: string;
  summary_json: Record<string, any>;
}

export interface IntegrationItem {
  id: number;
  name: string;
  integration_type: string;
  endpoint_url: string;
  has_credentials: boolean;
  is_active: boolean;
  health_status: string;
  retry_count: number;
  last_synced_at: string | null;
  last_error: string | null;
}

export async function fetchEnterpriseDashboard() {
  const res = await apiClient.get("/enterprise/dashboard");
  return res.data.data;
}

export async function fetchVulnerabilities(params?: Record<string, string | number>) {
  const res = await apiClient.get("/vulnerabilities", { params });
  return res.data.data;
}

export async function createVulnerability(payload: Record<string, any>) {
  const res = await apiClient.post("/vulnerabilities", payload);
  return res.data.data;
}

export async function exportVulnerabilitiesApi(params: {
  format: "csv" | "json";
  search?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/vulnerabilities/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function fetchRemediationTasks(params?: Record<string, string | number>) {
  const res = await apiClient.get("/remediation/tasks", { params });
  return res.data.data;
}

export async function createRemediationTask(payload: Record<string, any>) {
  const res = await apiClient.post("/remediation/tasks", payload);
  return res.data.data;
}

export async function exportRemediationTasksApi(params: {
  format: "csv" | "json";
  status?: string;
}): Promise<Blob> {
  const res = await apiClient.get("/remediation/tasks/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportAssetRiskApi(params: {
  format: "csv" | "json";
}): Promise<Blob> {
  const res = await apiClient.get("/asset-risk/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function exportComplianceControlsApi(
  frameworkId: number,
  format: "csv" | "json"
): Promise<Blob> {
  const res = await apiClient.get(`/compliance/frameworks/${frameworkId}/export`, {
    params: { format },
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function verifyRemediationTask(taskId: number, verification_evidence: string) {
  const res = await apiClient.post(`/remediation/tasks/${taskId}/verify`, {
    verification_evidence,
  });
  return res.data.data;
}

export async function fetchAssetRiskProfiles() {
  const res = await apiClient.get("/asset-risk");
  return res.data.data;
}

export async function calculateAssetRisk(payload: Record<string, any>) {
  const res = await apiClient.post("/asset-risk/calculate", payload);
  return res.data.data;
}

export async function fetchComplianceFrameworks() {
  const res = await apiClient.get("/compliance/frameworks");
  return res.data.data;
}

export async function fetchFrameworkControls(frameworkId: number) {
  const res = await apiClient.get(`/compliance/frameworks/${frameworkId}/controls`);
  return res.data.data;
}

export async function fetchComplianceAssessments() {
  const res = await apiClient.get("/compliance/assessments");
  return res.data.data;
}

export async function fetchComplianceGaps() {
  const res = await apiClient.get("/compliance/gaps");
  return res.data.data;
}

export async function assessComplianceControl(controlId: number, payload: Record<string, any>) {
  const res = await apiClient.post(`/compliance/controls/${controlId}/assessments`, payload);
  return res.data.data;
}

export async function fetchEnterpriseReports() {
  const res = await apiClient.get("/reports");
  return res.data.data;
}

export async function generateEnterpriseReport(payload: Record<string, any>) {
  const res = await apiClient.post("/reports/generate", payload);
  return res.data.data;
}

export async function fetchIntegrations() {
  const res = await apiClient.get("/integrations");
  return res.data.data;
}

export async function exportIntegrationsApi(params: {
  format: "csv" | "json";
}): Promise<Blob> {
  const res = await apiClient.get("/integrations/export", {
    params,
    responseType: "blob",
  });
  return res.data as Blob;
}

export async function createIntegration(payload: Record<string, any>) {
  const res = await apiClient.post("/integrations", payload);
  return res.data.data;
}

export async function syncIntegration(integrationId: number) {
  const res = await apiClient.post(`/integrations/${integrationId}/sync`, {});
  return res.data.data;
}

export async function fetchWebhooks() {
  const res = await apiClient.get("/integrations/webhooks");
  return res.data.data;
}
