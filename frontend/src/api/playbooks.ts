import { apiClient } from "./client";

export interface PlaybookStep {
  step_number: number;
  title: string;
  guidance: string;
  required?: boolean;
}

export interface ResponsePlaybook {
  id: number;
  code: string;
  title: string;
  category: string;
  severity_scope: string;
  description: string;
  steps_json: PlaybookStep[];
  is_active: boolean;
  created_at?: string;
}

export interface PlaybookRunStep extends PlaybookStep {
  completed: boolean;
  completed_by_id?: number | null;
  completed_at?: string | null;
  notes?: string;
}

export interface IncidentPlaybookRun {
  id: number;
  incident_id: number;
  playbook_id: number;
  status: string;
  step_states: PlaybookRunStep[];
  started_at?: string;
  completed_at?: string | null;
}

export async function fetchPlaybooks(): Promise<ResponsePlaybook[]> {
  const res = await apiClient.get("/playbooks");
  return res.data?.data?.items ?? [];
}

export async function createPlaybook(payload: {
  code: string;
  title: string;
  category: string;
  severity_scope: string;
  description: string;
  steps_json: PlaybookStep[];
}): Promise<ResponsePlaybook> {
  const res = await apiClient.post("/playbooks", payload);
  return res.data?.data;
}

export async function fetchIncidentPlaybookRuns(
  incidentId: number
): Promise<IncidentPlaybookRun[]> {
  const res = await apiClient.get(`/playbooks/incidents/${incidentId}`);
  return res.data?.data?.items ?? [];
}

export async function attachPlaybookToIncident(
  incidentId: number,
  playbookId: number
): Promise<IncidentPlaybookRun> {
  const res = await apiClient.post(`/playbooks/incidents/${incidentId}/attach`, {
    playbook_id: playbookId,
  });
  return res.data?.data;
}

export async function updatePlaybookRunStep(
  runId: number,
  stepNumber: number,
  completed: boolean,
  notes: string
): Promise<IncidentPlaybookRun> {
  const res = await apiClient.patch(`/playbooks/runs/${runId}/steps/${stepNumber}`, {
    completed,
    notes,
  });
  return res.data?.data;
}
