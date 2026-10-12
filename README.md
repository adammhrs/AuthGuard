# A Lightweight Risk-Based Authentication Security Monitoring and Early Warning System for Resource-Constrained Organisations

FYP II implementation. See `/docs` for architecture, database schema, detection rules, and risk model documentation as they are built out.

## Project Structure

```
fyp-auth-monitor/
├── monitored-app/              # Monitored Environment (runs in Ubuntu VM)
│   ├── backend/                 # Node.js + Express - serves the app, generates auth events
│   └── frontend/                # HTML/CSS/JS - simulated login/reset/privileged-login UI
│
├── monitoring-platform/        # Monitoring Platform (runs on Windows host)
│   ├── backend/                 # Node.js + Express - REST API, detection engine, risk engine
│   │   └── config/               # db.js, schema.sql, init.sql
│   └── frontend/                # React + Vite - Explainable Alert Dashboard
│
├── docs/                        # Architecture & schema documentation
├── docker-compose.yml           # Orchestrates PostgreSQL + both backend services
└── .gitignore
```

## Architecture

```
Ubuntu VM                                  Windows Host
└── Simulated Authentication Web App        └── Monitoring Platform
    (monitored-app)                             ├── Backend (REST API)
         │                                       ├── Detection Engine
         │            REST API                   ├── Risk Engine
         └──────────────────────────────────►    ├── PostgreSQL
                                                   └── React Dashboard
```

Both currently run on the same laptop (VM + host), communicating over REST API.

## Detection Profiles (fixed, do not alter thresholds)

| Profile | Condition | Window |
|---|---|---|
| Failed Login Burst (early warning) | ≥3 failed logins, same username | 5 min |
| Brute Force | ≥5 failed logins, same IP + same username | 5 min |
| Password Spraying | ≥5 different usernames, same IP, common password | 10 min |
| Suspicious Privileged Login | Successful privileged login + ≥1 contextual risk factor | n/a |

## Risk Scoring

Final Risk Score = Base Score (per threat type) + Contextual Modifiers, capped at 100.

Base scores: Failed Login Burst = 20 · Brute Force = 70 · Password Spraying = 65 · Suspicious Privileged Login = 50

| Modifier | Weight |
|---|---|
| Admin/privileged account targeted | +20 |
| Multiple IP addresses | +15 |
| Off-hours login | +10 |
| Unknown device | +10 |
| Password reset after failures | +10 |

Risk Levels: Low (0–29) · Medium (30–59) · High (60–79) · Critical (80–100)

See `docs/database-schema.md` for how this is modelled relationally.

## Portability / Reproducibility

This project is developed primarily on a Windows PC but must be fully reproducible on a second machine (e.g. a laptop) for the FYP viva, using only:

1. Clone the GitHub repository
2. Copy each `.env.example` → `.env` and fill in local values
3. `docker compose up --build` (or manual `npm install` + `npm run dev` per service)

No hardcoded paths, IPs, ports, or credentials exist in source code — all machine-specific values live in `.env` files, which are git-ignored. Only `.env.example` templates are committed.

## Docker Reference

**Required software on the host machine:**
- Docker Desktop (includes Docker Compose)

**Services defined in `docker-compose.yml`:**

| Service | Image/Build | Port | Purpose |
|---|---|---|---|
| `postgres` | `postgres:16-alpine` | 5432 | Authentication Event Repository (schema auto-applied on first run via `init.sql` + `schema.sql`) |
| `monitoring-backend` | `./monitoring-platform/backend` | 5000 | REST API, detection engine, risk engine |
| `monitored-app` | `./monitored-app` | 4000 | Simulated authentication web app |

**Startup:**
```
docker compose up --build
```

**Shutdown:**
```
docker compose down
```

**Reset (wipes the database volume — use when schema changes):**
```
docker compose down -v
docker compose up --build
```

**Note:** the React dashboard (`monitoring-platform/frontend`) is currently run outside Docker via `npm run dev` for fast local iteration. It can be containerised later in Phase 9 (integration) if needed for the viva laptop.

## Getting Started (local development)

### Prerequisites
- Node.js 20+
- PostgreSQL 16 (or use Docker)
- Docker + Docker Compose (optional but recommended)

### 1. Environment variables
Copy each `.env.example` to `.env` and fill in local values:
```
cp monitored-app/backend/.env.example monitored-app/backend/.env
cp monitoring-platform/backend/.env.example monitoring-platform/backend/.env
cp monitoring-platform/frontend/.env.example monitoring-platform/frontend/.env
```

### 2. Install dependencies
```
cd monitored-app/backend && npm install
cd ../../monitoring-platform/backend && npm install
cd ../frontend && npm install
```

### 3. Run with Docker (recommended)
```
docker compose up --build
```
This also creates and populates the database schema automatically on first run.

### 4. Or run manually (three terminals + local PostgreSQL)
```
# One-time: apply the schema to your local PostgreSQL database
cd monitoring-platform/backend && node scripts/init-db.js

# Terminal 1
cd monitoring-platform/backend && npm run dev
# Terminal 2
cd monitoring-platform/frontend && npm run dev
# Terminal 3
cd monitored-app/backend && npm run dev
```

### 5. Verify setup
- Monitored app: http://localhost:4000/api/health
- Monitoring platform API: http://localhost:5000/api/health
- Dashboard: http://localhost:5173

## Implementation Status (Phase Tracker)

- [x] Phase 1 — Project setup
- [x] Phase 2 — Database schema
- [x] Phase 3 — Authentication event generator
- [ ] Phase 4 — REST API (event collection)
- [ ] Phase 5 — Detection engine
- [ ] Phase 6 — Risk engine
- [ ] Phase 7 — Alert enrichment (MITRE ATT&CK + recommended actions)
- [ ] Phase 8 — React dashboard
- [ ] Phase 9 — Integration
- [ ] Phase 10 — Testing & evaluation
