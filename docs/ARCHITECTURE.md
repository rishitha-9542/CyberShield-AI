# CyberShield AI — System Architecture Document

## 1. High-Level Architecture

CyberShield AI follows a decoupled, event-driven, multi-tier architecture designed for high-throughput telemetry ingestion, asynchronous ML inference, and responsive SOC operations.

```mermaid
flowchart TB
    subgraph Clients["Clients & Telemetry Sources"]
        UI["React + TypeScript + Tailwind SPA"]
        Shippers["Log Shippers / Syslog / Webhooks"]
    end

    subgraph Edge["API Gateway & Auth Layer"]
        Nginx["Nginx Reverse Proxy (TLS / Rate Limit)"]
        FlaskAPI["Flask REST API + SSE (/api/v1)"]
    end

    subgraph Async["Asynchronous Processing Tier"]
        Redis[("Redis 7 (Broker, Cache, IOC Sets, Pub/Sub)")]
        CeleryIngest["Celery Workers: Log Parsing & Normalization"]
        CeleryML["Celery Workers: Scikit-learn Anomaly & Training"]
        CeleryBeat["Celery Beat: Scheduled TI Sync & Risk Scoring"]
    end

    subgraph Data["Persistence Tier"]
        MySQL[("MySQL 8.0 (Relational Store & Partitioned Logs)")]
        ModelStore["Model Registry (Joblib / Disk Volume)"]
    end

    UI -->|HTTPS / SSE| Nginx
    Shippers -->|HTTPS + API Key| Nginx
    Nginx --> FlaskAPI
    FlaskAPI -->|Read/Write| MySQL
    FlaskAPI -->|Cache / Enqueue / PubSub| Redis
    Redis --> CeleryIngest
    Redis --> CeleryML
    CeleryBeat --> Redis
    CeleryIngest -->|Normalized Events & Alerts| MySQL
    CeleryML -->|Anomaly Alerts & Metrics| MySQL
    CeleryML <-->|Load/Save Models| ModelStore
```

---

## 2. Technology Stack & Architectural Layers

### 2.1 Backend Architecture (Python 3.11 + Flask)
Organized using the **Application Factory** pattern with clean separation of concerns:
- **API / Blueprint Layer (`app/api/v1/`)**: HTTP request parsing, Marshmallow/Pydantic schema validation, RBAC decorators, response serialization.
- **Service Layer (`app/services/`)**: Pure business logic (alert correlation, incident SLA calculation, risk scoring, AI assistant query orchestration).
- **Repository / Data Access Layer (`app/repositories/`)**: Encapsulated SQLAlchemy 2.0 queries, pagination, bulk inserts, and transaction management.
- **ML Engine (`app/ml/`)**: Scikit-learn pipelines (`StandardScaler`, `IsolationForest`, `RandomForestClassifier`), feature extractors, cross-validation, and versioned model registry.
- **Background Tasks (`app/tasks/`)**: Idempotent Celery tasks for log ingestion, IOC enrichment, ML batch scoring, scheduled TI feed polling, and report generation.

### 2.2 Frontend Architecture (React + TypeScript + Tailwind CSS)
- **Feature-Based Modular Structure (`src/features/`)**: Co-located components, hooks, types, and API slices for `auth`, `dashboard`, `logs`, `alerts`, `incidents`, `threat-intel`, `assets`, `ml-models`, `ai-assistant`, and `admin`.
- **State Management**:
  - Server state: TanStack Query (React Query) for caching, background refetching, and optimistic updates.
  - Client/Auth state: React Context + typed reducers for session, theme, and live SSE alert notifications.
- **UI & Visualization**: Tailwind CSS design system with dark-mode-first SOC palette, accessible components, and interactive charts (Recharts / SVG) for telemetry timelines, MITRE ATT&CK heatmaps, and risk gauges.

### 2.3 Security Architecture
1. **Authentication & Session Security**: Argon2id password hashing, short-lived JWT access tokens, rotating refresh tokens stored as SHA-256 hashes, optional TOTP MFA, and explicit token revocation list in Redis.
2. **Authorization (RBAC)**: Role-permission matrix enforced server-side via `@require_permissions(...)` decorators and mirrored in frontend route guards.
3. **API & Input Hardening**: Strict payload size limits, schema validation rejecting unknown fields, parameterized SQLAlchemy ORM queries (zero raw string-concatenated SQL), CORS allowlist, and security headers (`CSP`, `X-Frame-Options`, `X-Content-Type-Options`, `HSTS`).
4. **Defensive-Only Guardrails**: Playbook actions and AI Assistant tools are restricted to an explicit allowlist of defensive actions (alerting, blocking recommendations, session revocation, read-only log queries).
5. **Auditability**: Append-only `audit_logs` table capturing actor, IP, user-agent, action, target resource, and before/after state diff.

---

## 3. Complete Project Folder Structure

```text
CyberShield-AI/
├── .github/
│   ├── workflows/
│   │   ├── backend-ci.yml          # Pytest, Flake8, Black, Bandit, MySQL/Redis services
│   │   ├── frontend-ci.yml         # Jest, TypeScript check, ESLint, Vite build
│   │   └── docker-build.yml        # Multi-stage Docker image verification
│   └── PULL_REQUEST_TEMPLATE.md
├── docs/
│   ├── SRS.md
│   ├── ARCHITECTURE.md
│   ├── DATABASE_DESIGN.md
│   ├── API_SPEC.md
│   └── SECURITY_POLICY.md
├── backend/
│   ├── app/
│   │   ├── __init__.py             # Flask app factory & extension binding
│   │   ├── config.py               # Dev / Test / Prod configurations
│   │   ├── extensions.py           # SQLAlchemy, Migrate, Redis, Celery, Marshmallow
│   │   ├── models/                 # SQLAlchemy 2.0 ORM models
│   │   ├── schemas/                # Marshmallow validation & serialization schemas
│   │   ├── repositories/           # Database query & bulk-op abstractions
│   │   ├── services/               # Core business logic & orchestration
│   │   ├── api/
│   │   │   └── v1/                 # Versioned REST & SSE blueprints
│   │   ├── ml/
│   │   │   ├── features/           # Windowed telemetry feature extractors
│   │   │   ├── detectors/          # IsolationForest, RandomForest, Ensemble
│   │   │   └── registry.py         # Model versioning & joblib persistence
│   │   ├── tasks/                  # Celery async tasks & beat schedules
│   │   └── utils/                  # Security, crypto, parsers, validators
│   ├── migrations/                 # Alembic / Flask-Migrate scripts
│   ├── tests/
│   │   ├── unit/
│   │   ├── integration/
│   │   └── ml/
│   ├── celery_worker.py
│   ├── run.py
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   └── Dockerfile
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── api/                    # Axios client, interceptors, SSE client
│   │   ├── components/             # Shared UI primitives (badges, tables, modals)
│   │   ├── layouts/                # SOC shell, sidebar, topbar, alert banner
│   │   ├── features/               # Domain modules (alerts, logs, incidents, etc.)
│   │   ├── hooks/                  # Reusable hooks (useAuth, useSSE, useDebounce)
│   │   ├── types/                  # Shared TypeScript interfaces
│   │   ├── utils/                  # Formatters, severity helpers, validators
│   │   ├── App.tsx
│   │   └── main.tsx
│   ├── tests/                      # Jest + React Testing Library suites
│   ├── package.json
│   ├── tsconfig.json
│   ├── tailwind.config.js
│   └── Dockerfile
├── infra/
│   ├── nginx/
│   │   └── default.conf
│   └── mysql/
│       └── init.sql
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

---

## 4. Git Branching, Commit & PR Strategy

To achieve **100+ meaningful commits** and **100+ meaningful Pull Requests** while maintaining a clean, production-grade history:

### 4.1 Branching Model (GitHub Flow + Integration)
- `main`: Always deployable, protected branch. Requires passing CI (`backend-ci`, `frontend-ci`) and PR merge.
- `feature/<module>-<short-scope>`: Short-lived feature branches (1–3 days max, 1 focused PR per sub-module or vertical slice).
- `fix/<module>-<issue>`: Bug fixes with regression tests.
- `chore/<scope>`: CI/CD, Docker, dependency, or documentation updates.

### 4.2 Commit & PR Discipline
- **Conventional Commits**: `<type>(<scope>): <imperative summary>`
  - Types: `feat`, `fix`, `refactor`, `test`, `docs`, `ci`, `chore`, `perf`, `security`
  - Example: `feat(ml): add windowed feature extractor for brute-force detection`
- **Atomic PRs (Target: 100–130 PRs total across 8 phases)**:
  - Each module is decomposed into granular, reviewable PRs (e.g., Model + Migration PR -> Repository + Service PR -> API Blueprint + Tests PR -> Frontend UI + Jest Tests PR).
  - Every PR must include unit/integration tests and pass all linters before merging.

---

## 5. Testing & Quality Standards per Module

| Layer | Tools | Minimum Standard |
| :--- | :--- | :--- |
| **Backend Unit & Integration** | `pytest`, `pytest-cov`, `factory-boy` | >= 85% line coverage; every API endpoint tested for happy path, 400 validation, 401/403 RBAC, and 404 |
| **ML Pipeline** | `pytest`, `scikit-learn` metrics | Reproducible seed tests, schema shape assertions, minimum F1/precision thresholds on synthetic validation sets |
| **Backend Static Analysis** | `flake8`, `black`, `isort`, `bandit` | Zero lint errors, zero high-severity Bandit security findings |
| **Frontend Unit & Component** | `jest`, `@testing-library/react` | >= 80% coverage on hooks, utils, and interactive feature components |
| **Frontend Static Analysis** | `tsc --noEmit`, `eslint`, `prettier` | Zero TypeScript `any` leaks in strict mode, zero ESLint errors |
| **CI/CD Gate** | GitHub Actions | All PRs blocked from merge if any test, typecheck, or linter fails |
