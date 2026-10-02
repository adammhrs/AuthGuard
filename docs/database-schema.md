# Database Schema — Authentication Event Repository

Implements the data layer for: `Authentication Events → Detection Engine → Risk Engine → Alerts`.

Source of truth: `monitoring-platform/backend/config/schema.sql` (this doc explains the design decisions behind it; the SQL is what actually runs).

## Tables

### `authentication_events`
The raw Authentication Event Repository. One row per event received from the Monitored Environment via the REST API (Phase 4).

| Column | Type | Notes |
|---|---|---|
| event_id | UUID (PK) | |
| event_timestamp | TIMESTAMPTZ | when the event occurred |
| event_type | login \| password_reset | |
| login_status | success \| failed | required when event_type = login |
| username | VARCHAR | |
| user_role | standard \| privileged | drives Suspicious Privileged Login rule |
| source_ip | INET | |
| device_id | VARCHAR | nullable |
| is_off_hours | BOOLEAN | contextual flag, evaluated at ingestion |
| is_known_device | BOOLEAN | contextual flag, evaluated at ingestion |
| received_at | TIMESTAMPTZ | server-side ingestion time |

Indexed on `(username, event_timestamp)` and `(source_ip, event_timestamp)` because every detection rule is a sequence query of the form "events for X in the last N minutes."

### `detected_threats`
Output of the **Detection Engine only** (Phase 5). Records that a mandatory detection condition was satisfied — nothing about risk. This is the architectural boundary the project specification requires: *"Detection = what threat is happening. Risk scoring = how serious is this threat."*

| Column | Notes |
|---|---|
| threat_type | one of the 4 approved profiles |
| primary_username / source_ip | the identity the rule matched on |
| detection_window_start/end, event_count | the sequence evidence window |

### `threat_events` (join table)
Links a `detected_threats` row to the exact `authentication_events` rows that triggered it — preserves "relevant authentication context" for explainability.

### `risk_modifiers` (reference table)
The 5 approved contextual modifiers, stored as data rather than hardcoded, so the risk engine reads weights from the database instead of embedding magic numbers in code:

| modifier_code | weight |
|---|---|
| privileged_account | 20 |
| multiple_source_ips | 15 |
| off_hours_login | 10 |
| unknown_device | 10 |
| password_reset_after_failures | 10 |

### `alerts`
Output of the **Hybrid Risk-Based Alert Prioritisation Model** (Phase 6) plus MITRE ATT&CK + recommended action enrichment (Phase 7). One alert per detected threat.

| Column | Notes |
|---|---|
| base_score | fixed per threat_type: Failed Login Burst=20, Brute Force=70, Password Spraying=65, Suspicious Privileged Login=50 |
| modifier_total | sum of triggered modifier weights |
| final_score | base + modifiers, capped at 100 |
| risk_level | Low (0–29) / Medium (30–59) / High (60–79) / Critical (80–100) |
| is_early_warning | true only for Failed Login Burst — it is not a confirmed attack |
| mitre_technique_id / name | e.g. T1110.001 / Brute Force: Password Guessing |
| explanation, recommended_action | plain-language text for the dashboard |

### `alert_modifiers` (join table)
Records exactly which of the 5 modifiers fired on a given alert — required so the dashboard can show *why* the score is what it is.

## Verified

The schema was applied against a local PostgreSQL 16 instance and confirmed to:
- create all 6 tables, indexes, and seed the 5 modifier rows with the approved weights
- reject an invalid `event_type` and a `login` event missing `login_status` (constraint enforcement works)
- support a full insert chain: `detected_threats` → `alerts` → `alert_modifiers`, queried back joined exactly as the dashboard will need it (confirmed against the Brute Force worked example from the project spec: base 70 + privileged(20) + multi-IP(15) + off-hours(10) = 115 → capped at 100 → Critical)

## How it's applied

- **Docker (recommended):** `docker-compose.yml` mounts `init.sql` and `schema.sql` into `/docker-entrypoint-initdb.d/`, so `docker compose up` initialises the schema automatically on first run.
- **Manual local PostgreSQL:** run `node scripts/init-db.js` from `monitoring-platform/backend` after setting up `.env`.
