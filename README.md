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
