export type SourceType =
  | "linux_system"
  | "windows_event"
  | "application"
  | "authentication"
  | "network_security";

export type ParserType = "json" | "syslog" | "linux_auth" | "windows_event" | "generic_app";

export interface LogSource {
  id: number;
  name: string;
  source_type: SourceType;
  parser_type: ParserType;
  description: string;
  owner_id: number | null;
  is_active: boolean;
  connection_status: string;
  config_json: Record<string, unknown>;
  allowed_roles: string[];
  ingest_key_prefix: string | null;
  ingest_key?: string;
  last_seen_at: string | null;
  created_at: string | null;
}

export interface IngestionBatch {
  id: number;
  batch_uuid: string;
  source_id: number;
  submitted_by: number | null;
  ingest_mode: string;
  idempotency_key: string | null;
  status: string;
  total_records: number;
  parsed_records: number;
  duplicate_records: number;
  failed_records: number;
  original_filename: string | null;
  error_summary: string | null;
  pipeline_stage: string;
  attempts: number;
  created_at: string | null;
  completed_at: string | null;
}

export interface ParsingErrorItem {
  id: number;
  batch_id: number;
  source_id: number;
  record_index: number;
  parser_name: string;
  error_code: string;
  error_message: string;
  raw_record: string;
  created_at: string | null;
}

export interface SecurityEventItem {
  id: number;
  event_uuid: string;
  batch_id: number;
  source_id: number;
  event_hash: string;
  event_timestamp: string;
  ingested_at: string;
  hostname: string | null;
  source_ip: string | null;
  destination_ip: string | null;
  username: string | null;
  event_category: string;
  event_action: string;
  severity: "critical" | "high" | "medium" | "low" | "info";
  protocol: string | null;
  parser_name: string;
  parser_version: string;
  raw_event: string;
  parsed_attributes: Record<string, unknown>;
}

export interface IngestionStats {
  total_events: number;
  total_batches: number;
  total_parsing_errors: number;
  active_sources: number;
  by_severity: Record<string, number>;
  by_category: Record<string, number>;
}
