# CyberShield AI

AI-powered defensive cybersecurity monitoring platform for real-time log analysis, rule-based and machine-learning threat detection, security alerts, incident management, threat intelligence, risk assessment, and an AI Security Assistant.

## Technology Stack
- **Frontend**: React, TypeScript, Tailwind CSS
- **Backend**: Python 3.11, Flask, Marshmallow, SQLAlchemy 2.0
- **Database**: MySQL 8.0 (with partitioned `security_logs`)
- **Machine Learning**: Scikit-learn
- **Background Processing**: Redis 7, Celery
- **Testing**: Pytest, Jest
- **DevOps**: Docker, Docker Compose, GitHub Actions

## Defensive-Only Mandate
All capabilities in CyberShield AI are strictly defensive and authorized for Security Operations Center (SOC) monitoring, detection, triage, and incident response.

## Implemented Capabilities (Phases 1–6)
- **Authentication & RBAC**: Argon2id passwords, JWT access/refresh rotation with reuse detection, TOTP MFA + recovery codes, 4 roles (`admin`, `security_engineer`, `security_analyst`, `viewer`), and immutable audit logging.
- **Log Ingestion & Normalization**: Authorized log source management, REST/file-upload ingestion, 5-parser modular registry (`json`, `syslog`, `linux_auth`, `windows_event`, `generic_app`), Celery async processing, and SHA-256 deduplication.
- **SIEM Monitoring, Rule Detection & Alerts**: Deterministic match, threshold, and sequence correlation rules; deduplicated alert lifecycle (`new` → `acknowledged` → `investigating` → `resolved` / `false_positive`); analyst notes/history; transparent risk scoring; and Recharts monitoring dashboards.
- **SOC Operations, Cases, Investigations, SLAs & Notifications**: Full incident lifecycle with duplicate-alert prevention, structured investigation workspaces (separating observed evidence from hypotheses), multi-incident case management, elapsed-time SLA tracking, and Celery-backed in-app notifications.
- **AI Intelligence, ML & Threat Intelligence**: Scikit-learn `IsolationForest` anomaly detection with leak-free train/eval splits and z-score explainability, SSRF-safe STIX2/JSON/CSV Threat Intel feeds & IOC matching, cross-source correlation with TI/ML enrichment, and an evidence-grounded, prompt-injection-resistant AI Security Assistant.

## Documentation
- [Software Requirements Specification](docs/SRS.md)
- [System Architecture](docs/ARCHITECTURE.md)
- [Database Design](docs/DATABASE_DESIGN.md)
- [API Specification](docs/API_SPEC.md)
- [Security Policy](docs/SECURITY_POLICY.md)

## Phase 7: Enterprise Operations, Vulnerability Management & Compliance
- **Vulnerability Management** (`/api/v1/vulnerabilities`): CVE format & CVSS 0.0-10.0 validation, affected asset mapping, authorized batch imports with CVE deduplication, transparent risk prioritization, and separation-of-duties exception approvals.
- **Remediation & Asset Risk** (`/api/v1/remediation/tasks`, `/api/v1/asset-risk`): Mandatory verification evidence before task closure, time-bound risk acceptances, overdue tracking, and composite asset risk profiles integrating vulnerabilities, alerts, incidents, ML anomalies, and TI matches.
- **Compliance Management** (`/api/v1/compliance`): Seeded ISO/IEC 27001, NIST CSF, and CIS Controls structures, assessment workflows, evidence provenance, gap mapping, and documented readiness score methodology (explicitly distinguishing internal assessments from formal certification).
- **Enterprise Reporting** (`/api/v1/reports`): Live-DB reports across 8 domains with date/asset filters, CSV formula neutralization, PDF-1.4 export, and Celery scheduled generation.
- **Enterprise Integrations & Frontend** (`/api/v1/integrations`, `/enterprise/*`, `/vulnerabilities`, `/remediation`, `/compliance/*`): Fernet-encrypted credentials, SSRF URL validation, HMAC-SHA256 webhook verification with replay protection, and 8 responsive React pages.

## Phase 8: Production Readiness, Deployment & Release (`v1.0.0`)
- **Production Deployment**: Non-root Dockerfiles, `docker-compose.prod.yml` (internal MySQL/Redis networks, Celery worker & Beat, Nginx security headers), `.env.prod.example`, and fail-fast `ProductionConfig.validate`.
- **Background Reliability**: Celery Beat schedules, `BackgroundTaskRun` idempotency and dead-letter tracking, bounded exponential backoff, failure notifications, and `/api/v1/integrations/workers/health`.
- **Observability & Performance**: Structured JSON logging, `X-Request-ID`/`X-Correlation-ID` propagation, `/api/v1/observability/ready` & `/metrics`, and composite indexes (`ix_security_events_source_ts`, `ix_alerts_source_status`).
- **Backup & Recovery**: `backup_service.py`, `infra/scripts/backup_mysql.sh` & `restore_mysql.sh` with SHA-256 verification, and [RECOVERY_RUNBOOK.md](docs/RECOVERY_RUNBOOK.md).
- **Guides**: [DEPLOYMENT_GUIDE.md](docs/DEPLOYMENT_GUIDE.md) and [RELEASE_NOTES.md](docs/RELEASE_NOTES.md).
