# CyberShield AI — Security & Defensive-Only Policy

## 1. Defensive-Only Mandate
CyberShield AI is strictly a **defensive** cybersecurity monitoring and Security Operations Center (SOC) platform.
- **Permitted**: Log ingestion, normalization, anomaly detection, signature/IOC matching, alert triage, incident tracking, asset risk scoring, read-only AI telemetry analysis, and defensive response playbooks (session revocation, blocklist recommendations, notifications).
- **Prohibited**: Offensive exploitation, unauthorized port/vulnerability scanning of external targets, credential stuffing/harvesting, payload generation, or automated lateral movement.

## 2. Secure Coding Standards
- **Authentication**: Argon2id password hashing, 12+ char complexity policy, short-lived JWT access tokens (15m), rotating refresh tokens with family-wide reuse revocation, TOTP MFA with Fernet-encrypted secrets and single-use SHA-256 recovery codes, and sliding-window rate limiting + account lockout.
- **Authorization**: Server-side RBAC (`admin`, `security_engineer`, `security_analyst`, `viewer`) enforced via `@require_permissions` and `@require_roles` decorators, plus per-source ownership and `allowed_roles` anti-IDOR enforcement across all log source, batch, parsing-error, and event endpoints.
- **Configuration & Secret Protection**: Log source `config_json` payloads undergo recursive secret redaction (`password`, `api_key`, `token`, `private_key`, `client_secret`, etc.) on serialization; `ingest_key_hash` is never exposed and raw ingestion keys are shown only once at creation.
- **Safe Rule Evaluation**: Detection rules use a strict Marshmallow-validated predicate schema (`AND`/`OR`, allowlisted event fields and operators); `eval()` or arbitrary code execution is strictly prohibited. Risk scores are transparent triage indicators and never presented as proof of compromise.
- **SOC Isolation & Internal Notes**: Incidents, investigations, cases, and notifications enforce role-based and ownership anti-IDOR checks; internal investigation notes and case comments require `investigations:internal_notes` / `cases:internal_comments` permissions and are filtered from `viewer` timelines.
- **AI, ML & Threat Intel Security**: External Threat Intel feed URLs are validated against private/loopback/reserved SSRF ranges; feed/AI provider API keys are Fernet-encrypted and never returned in API responses; AI Security Assistant retrieval enforces source-level RBAC, neutralizes prompt-injection directives in untrusted logs, and never auto-executes response actions.
- **Audit Logging**: Security-relevant events recorded in `audit_logs` with sensitive keys (`password`, `token`, `secret`, `totp_code`) redacted.
- **SQL Safety**: Parameterized SQLAlchemy 2.0 ORM queries only; raw string-concatenated SQL is prohibited.
- **Input Validation**: Strict Marshmallow/Pydantic schemas rejecting unknown fields on all `/api/v1/*` endpoints.
- **Secrets Management**: Zero hardcoded credentials; all secrets injected via environment variables.
- **Static Security Analysis**: `bandit` and `npm audit` / ESLint security checks enforced in CI.

## Phase 7 Enterprise Security Controls
- **Vulnerability & Risk Separation of Duties**: Risk exceptions (`VulnerabilityException`) and time-bound risk acceptances (`RiskAcceptance`) require `remediation:approve` and block self-approval for non-admin users. Remediation closures require non-empty verification evidence via `/remediation/tasks/<id>/verify`.
- **Integration SSRF & Secret Protection**: Integration `endpoint_url` and webhook `target_url` are validated against loopback/private/link-local IP ranges. Integration credentials and webhook signing secrets are Fernet-encrypted at rest and never returned in API responses; nested `config_json` secrets are recursively redacted.
- **Webhook Integrity & Replay Prevention**: Inbound webhook deliveries require valid `X-CyberShield-Signature` HMAC-SHA256 digests (`hmac.compare_digest`) and unique `X-CyberShield-Delivery` nonces (`webhook_delivery_nonces`).
- **CSV Export Hardening**: All exported CSV cells neutralize leading `=`, `+`, `-`, `@`, `\t`, and `\r` characters to prevent spreadsheet formula injection.
