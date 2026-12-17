# CyberShield AI Production Deployment & Operations Guide

## 1. Prerequisites
- Docker Engine 24+ and Docker Compose v2
- TLS-terminating load balancer or reverse proxy certificate (recommended in front of Nginx)
- Dedicated `.env.prod` created from `.env.prod.example` with unique 32+ character secrets

## 2. Environment Variable Reference
| Variable | Purpose |
| --- | --- |
| `FLASK_ENV` | Set to `production` to enforce `ProductionConfig.validate` |
| `SECRET_KEY` | Flask session/CSRF secret (>= 32 chars) |
| `JWT_SECRET_KEY` | JWT signing key (>= 32 chars) |
| `MFA_ENCRYPTION_KEY` | Fernet key for MFA, feed keys, and integration credentials |
| `DATABASE_URL` | `mysql+pymysql://user:pass@mysql:3306/cybershield_prod` |
| `REDIS_PASSWORD` | Redis `requirepass` secret |
| `CELERY_BROKER_URL` | Redis DB 1 URL |
| `CELERY_RESULT_BACKEND` | Redis DB 2 URL |
| `CORS_ORIGINS` | Comma-separated explicit origins (never `*` in production) |

## 3. Production Startup
1. Copy `.env.prod.example` to `.env.prod` and populate strong secrets.
2. Build and start the stack:
   ```bash
   docker compose -f docker-compose.prod.yml up -d --build
   ```
3. Run database migrations and initial RBAC seeding:
   ```bash
   docker compose -f docker-compose.prod.yml exec backend flask db upgrade
   ```
4. Verify readiness and health:
   - `GET /api/v1/health`
   - `GET /api/v1/observability/ready`

## 4. Troubleshooting
- **Startup fails with `RuntimeError`**: `ProductionConfig.validate` blocked insecure defaults (`SECRET_KEY`, `JWT_SECRET_KEY`, `MFA_ENCRYPTION_KEY`, `sqlite://`, or `CORS_ORIGINS=*`).
- **Tasks remain `queued`**: Verify `celery_worker` and `celery_beat` containers are running and `redis` healthcheck passes.
- **Database backup/restore**: See [RECOVERY_RUNBOOK.md](file:///docs/RECOVERY_RUNBOOK.md).
