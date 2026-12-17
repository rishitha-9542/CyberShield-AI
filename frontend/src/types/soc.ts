export interface SecurityIncident {
  id: number;
  incident_ref: string;
  title: string;
  description: string;
  category: string;
  classification: string;
  severity: string;
  priority: string;
  risk_level: string;
  status: string;
  source_id: number | null;
  assigned_to: number | null;
  created_by: number | null;
  root_cause: string | null;
  resolution_summary: string | null;
  linked_alert_ids: number[];
  duration_minutes: number;
  created_at: string;
  resolved_at: string | null;
  closed_at: string | null;
}

export interface InvestigationItem {
  id: number;
  investigation_ref: string;
  incident_id: number;
  title: string;
  objective: string;
  hypothesis: string;
  status: string;
  assigned_to: number | null;
  conclusion: string | null;
  created_at: string;
}

export interface InvestigationFindingItem {
  id: number;
  finding_type: "observed_evidence" | "hypothesis" | "assumption";
  title: string;
  description: string;
  supporting_event_ids: number[];
  confidence: number;
  author_email: string | null;
  created_at: string;
}

export interface InvestigationEvidenceItem {
  id: number;
  evidence_type: string;
  reference_id: string;
  summary: string;
  added_by_email: string | null;
  created_at: string;
}

export interface SecurityCaseItem {
  id: number;
  case_ref: string;
  title: string;
  description: string;
  category: string;
  severity: string;
  priority: string;
  status: string;
  owner_id: number | null;
  collaborator_ids: number[];
  linked_incident_ids: number[];
  due_at: string | null;
  closure_reason: string | null;
  final_summary: string | null;
  sla_breached: boolean;
  created_at: string;
}

export interface NotificationItem {
  id: number;
  notification_uuid: string;
  event_type: string;
  title: string;
  message: string;
  resource_type: string | null;
  resource_id: number | null;
  is_read: boolean;
  created_at: string;
}

export interface NotificationPrefs {
  user_id: number;
  in_app_enabled: boolean;
  notify_on_critical: boolean;
  notify_on_assignment: boolean;
  notify_on_status_change: boolean;
  notify_on_comments: boolean;
  notify_on_sla_breach: boolean;
}

export interface SlaTrackingItem {
  id: number;
  policy_id: number;
  resource_type: string;
  resource_id: number;
  priority: string;
  response_due_at: string;
  resolution_due_at: string;
  is_response_breached: boolean;
  is_resolution_breached: boolean;
  is_overdue: boolean;
  remaining_seconds: number;
  is_elapsed_time_only: boolean;
}

export interface SlaOverviewData {
  total_tracked: number;
  active_tracked: number;
  breached_count: number;
  compliant_count: number;
  compliance_rate_percent: number;
  is_elapsed_time_only: boolean;
}

export interface SocOperationsOverview {
  open_incidents: number;
  total_incidents: number;
  critical_high_incidents: number;
  incidents_by_status: Record<string, number>;
  incidents_by_severity: Record<string, number>;
  active_investigations: number;
  open_cases: number;
  sla_breaches: number;
  recent_activity: Array<{
    id: number;
    incident_id: number;
    actor_email: string | null;
    activity_type: string;
    from_status: string | null;
    to_status: string | null;
    created_at: string;
  }>;
}
