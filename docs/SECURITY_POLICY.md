# CyberShield AI — Security & Defensive-Only Policy

## 1. Defensive-Only Mandate
CyberShield AI is strictly a **defensive** cybersecurity monitoring and Security Operations Center (SOC) platform.
- **Permitted**: Log ingestion, normalization, anomaly detection, signature/IOC matching, alert triage, incident tracking, asset risk scoring, read-only AI telemetry analysis, and defensive response playbooks (session revocation, blocklist recommendations, notifications).
- **Prohibited**: Offensive exploitation, unauthorized port/vulnerability scanning of external targets, credential stuffing/harvesting, payload generation, or automated lateral movement.

## 2. Secure Coding Standards
- **Authentication**: Argon2id password hashing, short-lived JWT access tokens, rotating HTTP-only refresh tokens, optional TOTP MFA.
- **SQL Safety**: Parameterized SQLAlchemy 2.0 ORM queries only; raw string-concatenated SQL is prohibited.
- **Input Validation**: Strict Marshmallow/Pydantic schemas rejecting unknown fields on all `/api/v1/*` endpoints.
- **Secrets Management**: Zero hardcoded credentials; all secrets injected via environment variables.
- **Static Security Analysis**: `bandit` and `npm audit` / ESLint security checks enforced in CI.
