export interface MLModelVersionItem {
  id: number;
  version: string;
  feature_names: string[];
  metrics: Record<string, number>;
  is_active: boolean;
  trained_at: string;
}

export interface MLModelItem {
  id: number;
  name: string;
  algorithm: string;
  description: string;
  anomaly_threshold: number;
  active_version_id: number | null;
  versions: MLModelVersionItem[];
}

export interface AnomalyResultItem {
  id: number;
  result_uuid: string;
  event_id: number;
  source_id: number;
  anomaly_score: number;
  is_anomaly: boolean;
  contributing_features: Array<{
    feature: string;
    value: number;
    baseline_mean: number;
    z_score: number;
  }>;
  explanation: string;
  evaluated_at: string;
}

export interface ThreatFeedItem {
  id: number;
  name: string;
  feed_format: string;
  feed_url: string | null;
  has_api_key: boolean;
  is_enabled: boolean;
  last_sync_status: string;
  last_synced_at: string | null;
}

export interface ThreatIocItem {
  id: number;
  indicator_uuid: string;
  ioc_type: string;
  value: string;
  confidence: number;
  severity: string;
  source_name: string;
  is_active: boolean;
}

export interface ThreatMatchItem {
  id: number;
  indicator_id: number;
  event_id: number;
  source_id: number;
  matched_field: string;
  matched_value: string;
  matched_at: string;
}

export interface CorrelationGroupItem {
  id: number;
  group_uuid: string;
  rule_id: number;
  entity_field: string;
  entity_value: string;
  source_ids: number[];
  event_count: number;
  ioc_match_count: number;
  max_anomaly_score: number | null;
  enriched_risk_score: number;
  explanation: string;
  first_seen_at: string;
  last_seen_at: string;
}

export interface AIProviderItem {
  id: number;
  name: string;
  provider_type: string;
  model_name: string;
  has_api_key: boolean;
  is_active: boolean;
}

export interface AIEvidenceItem {
  evidence_type: string;
  reference_id: number;
  summary: string;
}

export interface AIMessageItem {
  id: number;
  role: string;
  content: string;
  provider_name: string | null;
  confirmed_facts: string[];
  hypotheses: string[];
  recommendations: string[];
  evidences: AIEvidenceItem[];
}
