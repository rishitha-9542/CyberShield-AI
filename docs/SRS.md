# CyberShield AI — Software Requirements Specification (SRS)

## 1. Introduction

### 1.1 Purpose
This Software Requirements Specification (SRS) defines the functional, non-functional, security, and operational requirements for **CyberShield AI**, an AI-powered defensive cybersecurity monitoring platform. It serves as the authoritative specification for architecture, database design, API contracts, implementation phases, and verification.

### 1.2 Scope
CyberShield AI provides Security Operations Center (SOC) teams with unified visibility into organizational telemetry through:
- Real-time log ingestion, parsing, and normalization
- Rule-based and Scikit-learn ML-based anomaly and threat detection
- Automated security alerting, deduplication, and severity scoring
- Full-lifecycle incident management and defensive response playbooks
- Threat intelligence feed ingestion and Indicator of Compromise (IOC) correlation
- Asset inventory and dynamic risk posture assessment
- Conversational AI Security Assistant for triage, log querying, and remediation guidance
- Role-Based Access Control (RBAC), immutable audit logging, and compliance reporting

> [!IMPORTANT]
> **Defensive-Only Mandate:** All capabilities in CyberShield AI are strictly defensive and authorized. Offensive exploitation, unauthorized scanning, credential harvesting, or payload generation are explicitly out of scope and prohibited.

### 1.3 Target Users & Personas
| Persona | Role | Primary Responsibilities |
| :--- | :--- | :--- |
| **SOC Tier 1 Analyst** | `analyst_t1` | Monitor live alert queue, triage false positives, escalate confirmed threats |
| **SOC Tier 2/3 Responder** | `analyst_t2` | Investigate incidents, correlate IOCs, execute defensive playbooks |
| **Security Engineer** | `sec_engineer` | Configure log collectors, tune detection rules, manage ML models & TI feeds |
| **CISO / Security Manager** | `manager` | Review risk posture, SLA metrics, executive dashboards, compliance reports |
| **Platform Administrator** | `admin` | Manage users, RBAC roles, API keys, system health, and retention policies |

---

## 2. Functional Requirements

### 2.1 Authentication, Authorization & User Management (`FR-AUTH`)
- **FR-AUTH-01**: Users shall authenticate via email/username and password hashed with Argon2id or bcrypt (work factor >= 12).
- **FR-AUTH-02**: The platform shall issue short-lived JWT access tokens (15 min) and rotating HTTP-only refresh tokens (7 days) with revocation support in Redis/MySQL.
- **FR-AUTH-03**: Optional Time-based One-Time Password (TOTP) Multi-Factor Authentication (MFA) shall be supported for all accounts and enforceable for `admin` and `sec_engineer` roles.
- **FR-AUTH-04**: Fine-grained RBAC shall enforce permissions per endpoint and UI route across the 5 defined roles (`admin`, `manager`, `sec_engineer`, `analyst_t2`, `analyst_t1`).
- **FR-AUTH-05**: Scoped API keys (hashed at rest, prefix-identifiable) shall be supported for automated log shippers and integrations.

### 2.2 Log Ingestion, Parsing & Normalization (`FR-LOG`)
- **FR-LOG-01**: Accept logs via authenticated REST batch ingestion (`POST /api/v1/logs/ingest`), Syslog-compatible JSON/CEF payloads, and file upload (JSONL, CSV, Syslog).
- **FR-LOG-02**: Validate, sanitize, and enqueue incoming log batches to Celery workers via Redis for asynchronous parsing without blocking the ingestion API.
- **FR-LOG-03**: Normalize heterogeneous log formats (firewall, auth, web/HTTP, endpoint, cloud audit, DNS) into a unified Common Event Schema (CES) with timestamp (UTC), source/destination IP, port, protocol, actor, action, outcome, and raw payload.
- **FR-LOG-04**: Support full-text and structured filtering (time range, severity, source IP, event type, asset, free-text query) with sub-second pagination.
- **FR-LOG-05**: Enforce configurable retention and archival policies per log source.

### 2.3 Threat Detection & ML Anomaly Engine (`FR-DET`)
- **FR-DET-01**: **Signature / Rule Engine**: Evaluate normalized events against configurable detection rules (threshold, regex, sequence/correlation, CIDR/port matching) mapped to MITRE ATT&CK tactics and techniques.
- **FR-DET-02**: **ML Anomaly Detection (Scikit-learn)**:
  - Feature extraction pipeline transforming windowed event streams (request rates, unique ports, failed auth ratios, geo/ASN entropy, payload size distributions) into numeric feature vectors.
  - Support unsupervised anomaly models (`IsolationForest`, `LocalOutlierFactor`) and supervised classification (`RandomForestClassifier`, `GradientBoostingClassifier`) for known attack categories (brute-force, port-scan, DDoS spike, lateral movement indicators, data exfiltration anomalies).
  - Track model versions, training metrics (precision, recall, F1, ROC-AUC, contamination), feature importance, and drift indicators in the database.
- **FR-DET-03**: Asynchronous model training, evaluation, and hot-reloading via Celery workers without API downtime.

### 2.4 Security Alerts & Triage (`FR-ALT`)
- **FR-ALT-01**: Generate alerts when a detection rule triggers, an ML anomaly score exceeds threshold, or an IOC matches live telemetry.
- **FR-ALT-02**: Deduplicate and group correlated alerts within configurable time windows to prevent alert fatigue.
- **FR-ALT-03**: Assign dynamic severity (`critical`, `high`, `medium`, `low`, `info`) and confidence scores (0–100).
- **FR-ALT-04**: Support alert lifecycle states: `new` -> `acknowledged` -> `investigating` -> `resolved` | `false_positive` | `suppressed`.
- **FR-ALT-05**: Stream new critical/high alerts to the frontend in real time via Server-Sent Events (SSE) or WebSockets.

### 2.5 Incident Management & Defensive Playbooks (`FR-INC`)
- **FR-INC-01**: Escalate one or more alerts into a formal Security Incident with SLA tracking (MTTD, MTTR).
- **FR-INC-02**: Maintain an immutable incident timeline recording analyst notes, evidence attachments, status transitions, and automated actions.
- **FR-INC-03**: Execute **defensive-only** response playbooks (e.g., generate firewall blocklist recommendation, revoke compromised user session/API key, quarantine internal asset flag, dispatch Slack/Email/Webhook notification).
- **FR-INC-04**: Support post-incident root-cause analysis (RCA) and lessons-learned summaries.

### 2.6 Threat Intelligence & IOC Correlation (`FR-TI`)
- **FR-TI-01**: Ingest and manage Indicators of Compromise (IPv4/IPv6, domains, URLs, file hashes MD5/SHA256, CVEs) from authorized STIX/TAXII, CSV/JSON feeds, or manual analyst entry.
- **FR-TI-02**: Automatically enrich incoming logs and active alerts against active IOCs using Redis-cached lookup sets for low-latency matching.
- **FR-TI-03**: Track IOC confidence, source reputation, expiration/TTL, and sighting history.

### 2.7 Asset Inventory & Risk Assessment (`FR-RSK`)
- **FR-RSK-01**: Maintain an inventory of monitored assets (servers, endpoints, cloud workloads, network appliances, applications) with criticality ratings (`critical`, `high`, `medium`, `low`).
- **FR-RSK-02**: Compute a dynamic Asset Risk Score (0–100) combining asset criticality, open vulnerability/CVE exposure, recent alert frequency, and active incidents.
- **FR-RSK-03**: Provide an organizational Risk Posture Dashboard with trend history and top at-risk assets.

### 2.8 AI Security Assistant (`FR-AI`)
- **FR-AI-01**: Provide an interactive chat interface within the SOC console for natural-language security queries (e.g., "Summarize critical alerts in the last 24 hours", "Explain MITRE T1110 and how to remediate this brute-force incident").
- **FR-AI-02**: Translate natural-language questions into safe, parameterized, read-only database/log queries (strictly preventing SQL injection or unauthorized data access).
- **FR-AI-03**: Generate structured incident summaries, alert triage recommendations, and defensive remediation steps grounded in observed telemetry.

### 2.9 Audit Logging, Compliance & Reporting (`FR-AUD`)
- **FR-AUD-01**: Record an immutable audit trail of all authentication events, RBAC changes, rule/model updates, playbook executions, and incident actions.
- **FR-AUD-02**: Export compliance and executive summary reports (JSON, CSV, PDF-ready HTML) mapped to frameworks such as SOC 2, ISO 27001, and NIST CSF.

---

## 3. Non-Functional Requirements

| Category | Requirement | Target Metric |
| :--- | :--- | :--- |
| **Performance** | Log ingestion API acknowledgment | < 50 ms p95 for batches up to 1,000 events |
| **Performance** | Standard dashboard & alert query response | < 200 ms p95 |
| **Throughput** | Celery log normalization & detection pipeline | >= 5,000 events/sec (horizontally scalable workers) |
| **Availability** | Core API & Web UI uptime | 99.9% with graceful degradation if ML/AI services lag |
| **Security** | Transport & Storage | TLS 1.2+, AES-256 at rest for secrets, Argon2id/bcrypt passwords |
| **Security** | Input Validation & Protection | Strict Marshmallow/Pydantic schemas, parameterized SQLAlchemy queries, CSRF/XSS/CORS hardening |
| **Reliability** | Background task idempotency & retries | Exponential backoff + Dead Letter Queue (DLQ) in Celery/Redis |
| **Maintainability** | Code coverage & static analysis | >= 85% backend (Pytest), >= 80% frontend (Jest), strict TypeScript, Flake8/Black/ESLint |
| **Portability** | Containerized deployment | Full Docker Compose stack (Frontend, Flask API, Celery Worker, Celery Beat, MySQL 8, Redis) |
