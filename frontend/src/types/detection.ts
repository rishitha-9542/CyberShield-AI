import type { LogSource } from "./logs";

export type AlertSeverity = "critical" | "high" | "medium" | "low" | "info";
export type AlertStatus = "new" | "acknowledged" | "investigating" | "resolved" | "false_positive";
export type RuleType = "match" | "threshold" | "correlation";

export interface RuleConditionItem {
  field: string;
  operator: string;
  value: string | string[];
}

export interface DetectionRule {
  id: number;
  name: string;
  description: string;
  category: string;
  severity: AlertSeverity;
  rule_type: RuleType;
  is_enabled: boolean;
  is_system: boolean;
  mitre_tactic: string | null;
  mitre_technique: string | null;
  confidence: number;
  condition_json: {
    logic: "AND" | "OR";
    conditions: RuleConditionItem[];
    threshold?: { count: number; window_minutes: number; group_by: string[] };
    correlation?: { sequence_actions: string[]; window_minutes: number; group_by: string[] };
  };
  created_at: string | null;
  updated_at: string | null;
}

export interface DetectionResultItem {
  id: number;
  result_uuid: string;
  rule_id: number;
  rule_name: string | null;
  event_id: number;
  source_id: number;
  batch_id: number | null;
  status: string;
  evidence_json: Record<string, unknown>;
  evaluated_at: string;
}

export interface AlertItem {
  id: number;
  alert_uuid: string;
  fingerprint: string;
  title: string;
  description: string;
  severity: AlertSeverity;
  status: AlertStatus;
  confidence: number;
  category: string;
  rule_id: number | null;
  source_id: number;
  primary_event_id: number | null;
  assigned_to: number | null;
  hit_count: number;
  related_event_ids: number[];
  evidence_json: Record<string, unknown>;
  resolution_notes: string | null;
  first_seen_at: string;
  last_seen_at: string;
  resolved_at: string | null;
  risk_score: number | null;
  risk_level: string | null;
  risk_explanation: string | null;
}

export interface AlertNoteItem {
  id: number;
  author_id: number | null;
  author_email: string | null;
  content: string;
  created_at: string;
}

export interface AlertHistoryItem {
  id: number;
  actor_email: string | null;
  action: string;
  from_status: string | null;
  to_status: string | null;
  details: Record<string, unknown>;
  created_at: string;
}

export interface RiskAssessmentItem {
  id: number;
  alert_id: number;
  source_id: number;
  score: number;
  risk_level: string;
  event_severity_weight: number;
  confidence_weight: number;
  asset_importance_weight: number;
  evidence_factor: number;
  inputs: Record<string, unknown>;
  explanation: string;
  assessed_at: string;
}

export interface MonitoringDashboardData {
  total_events: number;
  active_rules: number;
  total_alerts: number;
  critical_high_alerts: number;
  total_detections: number;
  failed_or_partial_batches: number;
  avg_risk_score: number;
  max_risk_score: number;
  alert_status_distribution: Record<string, number>;
  detection_category_breakdown: Record<string, number>;
  event_volume_trends: Array<{ hour: string; count: number }>;
  source_health: LogSource[];
  recent_alerts: AlertItem[];
}
