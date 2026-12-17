# CyberShield AI Recovery & Security Hardening Runbook

## Recovery Objectives
- **Recovery Point Objective (RPO)**: 24 hours (daily automated `mysqldump` backups) or 15 minutes with binary log archiving enabled.
- **Recovery Time Objective (RTO)**: 30 minutes for container/database restoration onto clean infrastructure.

## Backup Procedure (MySQL 8)
1. Run `infra/scripts/backup_mysql.sh` with `MYSQL_HOST`, `MYSQL_USER`, `MYSQL_PASSWORD`, `MYSQL_DATABASE`, and `RETENTION_DAYS=14`.
2. The script executes `mysqldump --single-transaction --routines --triggers | gzip`, writes a `.sha256` manifest, verifies `sha256sum -c` and `gzip -t`, and prunes archives older than `RETENTION_DAYS`.

## Restore & Validation Procedure
1. **Never restore directly over a live production database without an isolated verification pass first.**
2. Provision an isolated target database and run `infra/scripts/restore_mysql.sh /backups/<archive>.sql.gz`.
3. Run `flask db current` and `flask db upgrade` (forward-only migrations) to confirm Alembic head matches `19532a29ea73` (or current head).
4. Probe `GET /api/v1/observability/ready` and `GET /api/v1/health` before routing production traffic.

## Accepted Residual Risks
- In-memory rate limiting resets on container restart when Redis is unavailable; production deployments should keep Redis healthy and enforce Nginx edge rate limits.
- Self-hosted ML model files in `/app/models_store` must be included in persistent volume snapshots alongside database backups.
