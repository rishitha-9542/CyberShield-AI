# CyberShield AI — Database & API Design

## 1. Database Design (MySQL 8.0)

### 1.1 Entity-Relationship Diagram

```mermaid
erDiagram
    USERS ||--o{ REFRESH_TOKENS : owns
    USERS ||--o{ API_KEYS : manages
    USERS ||--o{ AUDIT_LOGS : triggers
    USERS ||--o{ INCIDENTS : assigned_to
    USERS ||--o{ INCIDENT_NOTES : authors

    ASSETS ||--o{ SECURITY_LOGS : generates
    ASSETS ||--o{ ALERTS : affects
    ASSETS ||--o{ ASSET_VULNERABILITIES : has

    DETECTION_RULES ||--o{ ALERTS : triggers
    ML_MODELS ||--o{ ALERTS : detects
    THREAT_IOCS ||--o{ ALERTS : matches

    ALERTS }o--o| INCIDENTS : escalated_to
    INCIDENTS ||--o{ INCIDENT_NOTES : contains
    INCIDENTS ||--o{ PLAYBOOK_EXECUTIONS : runs
    PLAYBOOKS ||--o{ PLAYBOOK_EXECUTIONS : defines
```

### 1.2 Core Tables & Indexing Strategy

| Table | Purpose | Key Columns & Types | Critical Indexes & Partitioning |
| :--- | :--- | :--- | :--- |
| `users` | Platform accounts & MFA state | `id` (BIGINT PK), `email` (VARCHAR 255 UNIQUE), `username` (VARCHAR 64 UNIQUE), `full_name` (VARCHAR 120), `password_hash` (Argon2id VARCHAR 255), `mfa_enabled` (BOOLEAN), `mfa_secret_enc` (VARBINARY 512), `mfa_recovery_codes_hash` (JSON), `failed_login_attempts` (INT), `locked_until` (DATETIME(6)), `is_active` (BOOLEAN), `created_at` (DATETIME(6)) | `UNIQUE(email)`, `UNIQUE(username)` |
| `roles` | RBAC roles (`admin`, `security_engineer`, `security_analyst`, `viewer`) | `id` (INT PK), `name` (VARCHAR 64 UNIQUE), `description` (VARCHAR 255), `is_system` (BOOLEAN) | `UNIQUE(name)` |
| `permissions` | Granular endpoint permissions | `id` (INT PK), `code` (VARCHAR 64 UNIQUE), `description` (VARCHAR 255) | `UNIQUE(code)` |
| `user_roles` / `role_permissions` | Many-to-many RBAC mappings | `user_id`/`role_id`, `role_id`/`permission_id` | Composite PKs with `ON DELETE CASCADE` |
| `refresh_tokens` | Rotating JWT refresh tracking | `id` (INT PK), `user_id` (FK), `jti` (VARCHAR 64 UNIQUE), `token_hash` (CHAR 64 UNIQUE), `family_id` (VARCHAR 64), `expires_at` (DATETIME(6)), `revoked_at` (DATETIME(6) NULL) | `UNIQUE(token_hash)`, `INDEX(family_id)` |
| `revoked_access_tokens` | Immediate access token revocation | `id` (INT PK), `jti` (VARCHAR 64 UNIQUE), `user_id` (FK), `expires_at` (DATETIME(6)) | `UNIQUE(jti)` |
| `api_keys` | Scoped ingestor/integration keys | `id` (BIGINT PK), `user_id` (FK), `name` (VARCHAR 100), `key_prefix` (CHAR 12), `key_hash` (CHAR 64 UNIQUE), `scopes` (JSON), `last_used_at` (DATETIME(6)), `expires_at` (DATETIME(6)) | `UNIQUE(key_hash)`, `INDEX(key_prefix)` |
| `assets` | Monitored hosts, apps, endpoints | `id` (BIGINT PK), `hostname` (VARCHAR 255), `ip_address` (VARBINARY 16), `asset_type` (ENUM), `criticality` (ENUM), `risk_score` (DECIMAL 5,2), `owner_team` (VARCHAR 100), `tags` (JSON) | `INDEX(hostname)`, `INDEX(ip_address)`, `INDEX(risk_score DESC)` |
| `security_logs` | Normalized Common Event Schema | `id` (BIGINT), `event_time` (DATETIME(6)), `asset_id` (BIGINT NULL), `source_type` (VARCHAR 50), `severity` (ENUM), `src_ip` (VARBINARY 16), `dst_ip` (VARBINARY 16), `src_port` (INT UNSIGNED), `dst_port` (INT UNSIGNED), `protocol` (VARCHAR 16), `actor` (VARCHAR 128), `action` (VARCHAR 64), `outcome` (ENUM), `raw_payload` (JSON), `ingested_at` (DATETIME(6)) | **Composite PK `(id, event_time)`**; **RANGE Partitioned by `TO_DAYS(event_time)`** (monthly/weekly); `INDEX(event_time, severity)`, `INDEX(src_ip, event_time)`, `INDEX(asset_id, event_time)` |
| `detection_rules` | Signature, threshold & correlation rules | `id` (INT PK), `name` (VARCHAR 150 UNIQUE), `category` (VARCHAR 64), `severity` (ENUM), `rule_type` (`match`, `threshold`, `correlation`), `condition_json` (JSON), `is_enabled` (BOOLEAN), `is_system` (BOOLEAN) | `INDEX(is_enabled, rule_type)` |
| `detection_results` | Idempotent rule match evidence | `id` (INT PK), `rule_id` (FK), `event_id` (FK), `source_id` (FK), `dedup_hash` (CHAR 64), `evidence_json` (JSON), `evaluated_at` (DATETIME(6)) | `UNIQUE(rule_id, dedup_hash)` |
| `alerts` | Deduplicated security alerts | `id` (INT PK), `alert_uuid` (CHAR 36 UNIQUE), `fingerprint` (CHAR 64), `severity`, `status`, `hit_count`, `assigned_to` (FK NULL), `related_event_ids` (JSON) | `INDEX(status, severity, last_seen_at)` |
| `alert_histories` / `alert_notes` | Alert lifecycle timeline & notes | `alert_id` (FK), `actor_id` (FK), `action`, `from_status`, `to_status`, `content` | `INDEX(alert_id)` |
| `risk_assessments` | Explainable triage risk scores | `id` (INT PK), `alert_id` (FK UNIQUE), `score` (FLOAT), `risk_level`, `inputs_json` (JSON), `explanation` (TEXT) | `UNIQUE(alert_id)`, `INDEX(score)` |
| `ml_models` | Scikit-learn model registry | `id` (BIGINT PK), `name` (VARCHAR 120), `version` (VARCHAR 32), `algorithm` (VARCHAR 64), `artifact_path` (VARCHAR 255), `metrics_json` (JSON), `is_active` (BOOLEAN), `trained_at` (DATETIME(6)) | `UNIQUE(name, version)`, `INDEX(is_active)` |
| `threat_iocs` | Threat intelligence indicators | `id` (BIGINT PK), `ioc_type` (ENUM: `ip`, `domain`, `url`, `sha256`, `md5`, `cve`), `value` (VARCHAR 512), `value_hash` (CHAR 64 UNIQUE), `confidence` (TINYINT UNSIGNED), `source` (VARCHAR 100), `expires_at` (DATETIME(6)) | `UNIQUE(value_hash)`, `INDEX(ioc_type, expires_at)` |
| `alerts` | Triggered security alerts | `id` (BIGINT PK), `fingerprint` (CHAR 64), `title` (VARCHAR 255), `severity` (ENUM), `confidence` (TINYINT UNSIGNED), `status` (ENUM), `source_kind` (ENUM: `rule`, `ml`, `ioc`), `rule_id` (FK NULL), `ml_model_id` (FK NULL), `ioc_id` (FK NULL), `asset_id` (FK NULL), `incident_id` (FK NULL), `hit_count` (INT UNSIGNED), `first_seen` (DATETIME(6)), `last_seen` (DATETIME(6)) | `INDEX(status, severity, last_seen DESC)`, `INDEX(fingerprint, status)`, `INDEX(incident_id)` |
| `incidents` | Escalated security incidents | `id` (BIGINT PK), `incident_key` (VARCHAR 32 UNIQUE), `title` (VARCHAR 255), `severity` (ENUM), `status` (ENUM), `assigned_to` (FK NULL), `sla_due_at` (DATETIME(6)), `resolved_at` (DATETIME(6) NULL), `rca_summary` (TEXT) | `UNIQUE(incident_key)`, `INDEX(status, severity)`, `INDEX(assigned_to)` |
| `incident_notes` | Investigation timeline entries | `id` (BIGINT PK), `incident_id` (FK), `author_id` (FK), `note_type` (ENUM), `content` (TEXT), `created_at` (DATETIME(6)) | `INDEX(incident_id, created_at)` |
| `playbooks` | Defensive response workflows | `id` (BIGINT PK), `name` (VARCHAR 120 UNIQUE), `trigger_severity` (ENUM), `steps_json` (JSON), `is_enabled` (BOOLEAN) | `INDEX(is_enabled)` |
| `playbook_executions` | Audit of playbook runs | `id` (BIGINT PK), `playbook_id` (FK), `incident_id` (FK), `executed_by` (FK), `status` (ENUM), `output_json` (JSON), `started_at` (DATETIME(6)), `finished_at` (DATETIME(6)) | `INDEX(incident_id, started_at)` |
| `audit_logs` | Immutable compliance trail | `id` (BIGINT PK), `actor_id` (FK NULL), `actor_ip` (VARBINARY 16), `action` (VARCHAR 100), `resource_type` (VARCHAR 64), `resource_id` (VARCHAR 64), `details_json` (JSON), `created_at` (DATETIME(6)) | `INDEX(created_at DESC)`, `INDEX(actor_id, created_at)` |

> [!TIP]
> **IP Storage**: Storing IPv4/IPv6 addresses as `VARBINARY(16)` (using `INET6_ATON` / `INET6_NTOA` or Python `ipaddress` packed bytes) supports both IPv4 and IPv6 uniformly with compact indexing.

---

## 2. API Design (`/api/v1`)

### 2.1 Conventions & Standards
- **Base URL**: `/api/v1`
- **Content-Type**: `application/json` (except file uploads `multipart/form-data` and streams `text/event-stream`)
- **Authentication**: `Authorization: Bearer <jwt>` for users; `X-API-Key: <key>` for log shippers.
- **Standard Response Envelope**:
  ```json
  {
    "success": true,
    "data": {},
    "meta": { "page": 1, "per_page": 25, "total": 142 },
    "error": null
  }
  ```
- **Error Envelope**:
  ```json
  {
    "success": false,
    "data": null,
    "error": { "code": "VALIDATION_ERROR", "message": "Invalid IP format", "details": {} }
  }
  ```
- **Rate Limiting**: Redis-backed sliding window (e.g., 10 req/min on `/auth/login`, 120 req/min per user on standard endpoints, 1,000 req/min per API key on `/logs/ingest`).

### 2.2 Endpoint Catalog

#### Authentication & Users (`/auth`, `/users`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `POST` | `/auth/login` | Authenticate & issue JWT + refresh cookie | Public (Rate-limited) |
| `POST` | `/auth/refresh` | Rotate refresh token & issue new access token | Refresh Cookie |
| `POST` | `/auth/logout` | Revoke current access & refresh tokens | Authenticated |
| `POST` | `/auth/mfa/setup` | Generate TOTP secret & provisioning URI | Authenticated |
| `POST` | `/auth/mfa/verify` | Verify TOTP code & enable MFA | Authenticated |
| `GET` | `/users` | List platform users (paginated) | `admin`, `manager` |
| `POST` | `/users` | Create user & assign RBAC role | `admin` |
| `PATCH` | `/users/{id}` | Update role, active status, or profile | `admin` |
| `POST` | `/api-keys` | Issue scoped log-ingestion API key | `admin`, `sec_engineer` |

#### Logs & Ingestion (`/logs`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `POST` | `/logs/ingest` | Async batch log ingestion (up to 1,000 events) | API Key or `sec_engineer` |
| `POST` | `/logs/upload` | Upload JSONL/CSV/Syslog file for async parsing | `sec_engineer`, `analyst_t2` |
| `GET` | `/logs` | Search & filter normalized logs | All authenticated |
| `GET` | `/logs/stats` | Aggregated log volume & severity histograms | All authenticated |

#### Detection Rules & ML Models (`/rules`, `/ml`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `GET` | `/rules` | List detection rules & MITRE mappings | All authenticated |
| `POST` | `/rules` | Create new signature/correlation rule | `sec_engineer`, `admin` |
| `PATCH` | `/rules/{id}` | Enable/disable or tune rule thresholds | `sec_engineer`, `admin` |
| `GET` | `/ml/models` | List registered Scikit-learn models & metrics | All authenticated |
| `POST` | `/ml/train` | Trigger async Celery training job | `sec_engineer`, `admin` |
| `POST` | `/ml/models/{id}/activate` | Promote model version to active inference | `sec_engineer`, `admin` |

#### Alerts & Live Stream (`/alerts`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `GET` | `/alerts` | Filterable alert queue with severity/status | All authenticated |
| `GET` | `/alerts/stream` | Real-time Server-Sent Events (SSE) alert feed | All authenticated |
| `PATCH` | `/alerts/{id}/status` | Triage alert (`acknowledged`, `false_positive`, etc.) | `analyst_t1`+ |
| `POST` | `/alerts/bulk-triage` | Batch update alert statuses | `analyst_t1`+ |

#### Incidents & Playbooks (`/incidents`, `/playbooks`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `GET` | `/incidents` | List incidents with SLA & assignee filters | All authenticated |
| `POST` | `/incidents` | Create incident from one or more alert IDs | `analyst_t1`+ |
| `GET` | `/incidents/{id}` | Full incident detail, linked alerts, timeline | All authenticated |
| `PATCH` | `/incidents/{id}` | Update status, assignee, severity, or RCA | `analyst_t2`+ |
| `POST` | `/incidents/{id}/notes` | Append investigation note to timeline | `analyst_t1`+ |
| `GET` | `/playbooks` | List available defensive playbooks | All authenticated |
| `POST` | `/incidents/{id}/playbooks/{pb_id}/run` | Execute defensive playbook on incident | `analyst_t2`+ |

#### Threat Intelligence, Assets & Risk (`/threat-intel`, `/assets`, `/risk`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `GET` | `/threat-intel/iocs` | Search IOCs by type, value, source | All authenticated |
| `POST` | `/threat-intel/iocs` | Add IOCs or trigger feed sync | `sec_engineer`, `analyst_t2` |
| `GET` | `/assets` | List monitored assets & risk scores | All authenticated |
| `POST` | `/assets` | Register or update monitored asset | `sec_engineer`, `admin` |
| `GET` | `/risk/posture` | Org-wide risk score, trends, top risky assets | All authenticated |

#### AI Security Assistant, Audit & Health (`/ai`, `/audit`, `/health`)
| Method | Endpoint | Description | Auth / Role |
| :--- | :--- | :--- | :--- |
| `POST` | `/ai/assistant/chat` | Conversational security query & triage | All authenticated |
| `POST` | `/ai/assistant/summarize-incident/{id}` | Generate structured incident summary & RCA draft | `analyst_t1`+ |
| `GET` | `/audit/logs` | Query immutable platform audit trail | `admin`, `manager` |
| `GET` | `/reports/compliance` | Export SOC2/NIST/ISO summary report | `manager`, `admin` |
| `GET` | `/health` | Liveness & readiness (MySQL, Redis, Celery) | Public / Monitoring |

## Phase 7 Database & API Extensions (PRs #16–#20)
- **Migrations**: `ebc598eda221` (vulnerabilities), `3fe5680cc7d7` (remediation & asset risk), `324ee24cf87f` (compliance), `73b16ab30df9` (reporting), `8b9fe709147c` (integrations & webhooks).
- **Endpoints**: `/api/v1/vulnerabilities*`, `/api/v1/remediation/*`, `/api/v1/asset-risk*`, `/api/v1/compliance/*`, `/api/v1/reports*`, `/api/v1/integrations*`, `/api/v1/enterprise/dashboard`.
