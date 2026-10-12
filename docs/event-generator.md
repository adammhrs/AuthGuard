# Authentication Event Generator (Monitored Environment) — Phase 3

Implements the simulated authentication web application that generates realistic authentication events, per the approved architecture.

## What it does

- Serves a minimal login/password-reset web UI (`monitored-app/frontend`)
- Maintains a small set of simulated accounts (2 privileged, 5 standard) in `backend/data/accounts.js`, passwords bcrypt-hashed in memory — no plaintext storage, no real credentials
- On every login attempt or password reset, builds an authentication event and forwards it to the Monitoring Platform via REST API (`backend/services/eventService.js`)
- Degrades gracefully if the Monitoring Platform is unreachable (logs a warning, still returns a normal response to the user) — important since Phase 4 isn't built yet and the two services may start independently

## Event schema sent over REST

Matches the project specification's event structure exactly:

```json
{
  "timestamp": "2026-10-02T09:28:48.104Z",
  "event_type": "login",
  "login_status": "failed",
  "username": "alice",
  "user_role": "standard",
  "source_ip": "192.168.1.50",
  "device_id": "device-default-browser"
}
```

`event_type` is `login` or `password_reset`; `login_status` is `success`/`failed` for logins and `null` for resets.

**Design note:** `is_off_hours` and `is_known_device` are deliberately **not** sent by the monitored app. Per the Phase 2 schema design, these contextual flags are evaluated by the Monitoring Platform at ingestion time (Phase 4) — "known device" in particular requires server-side history (has this username used this device before?) that the monitored app has no way to know.

## Simulating controlled test traffic

Real brute-force/password-spraying tooling is explicitly out of scope (the project must stay defensive and controlled). Instead, the login/reset endpoints accept **optional** `source_ip` and `device_id` overrides:

```json
POST /api/auth/login
{ "username": "alice", "password": "wrong", "source_ip": "192.168.1.50", "device_id": "device-001" }
```

Left blank, these default to the real request IP and a fixed default device ID — normal, realistic behaviour. Overriding them lets a tester reproduce the exact repeated-event patterns the four detection rules look for, entirely within this controlled simulation — no real network attack involved.

The frontend's **Scenario Runner** panel wraps this into one click for each of the four profiles:

| Scenario | What it fires |
|---|---|
| Normal activity | 1 successful login |
| Failed Login Burst | 3 failed logins, same username, same IP |
| Brute Force | 5 failed logins, same IP + same username |
| Password Spraying | 5 different usernames, same IP, one common password |
| Suspicious Privileged Login | 1 successful privileged (admin) login from an unfamiliar IP |

This will be the primary tool used for Phase 10 detection validation later — no external tool (e.g. Postman) required, though Postman remains available per the approved stack if preferred.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Health check |
| GET | `/api/auth/accounts` | Lists simulated accounts (username + role only, never passwords) |
| POST | `/api/auth/login` | Attempts login, generates a `login` event |
| POST | `/api/auth/password-reset` | Simulates a password reset, generates a `password_reset` event |

## Verified

Tested directly against a running instance:
- Correct/incorrect credentials return `success`/`failed` correctly; unknown usernames behave as failed logins (so they still feed detection) rather than erroring
- Input validation rejects a login missing `password`; password reset rejects an unknown username
- Event delivery degrades gracefully with a logged warning when the Monitoring Platform (port 5000) isn't running, without blocking the user-facing response
- Verified actual wire payload against a mock receiver: matches the approved event schema exactly, including the `X-API-Key` header
- Brute Force scenario (5 failed attempts, same IP + username) manually fired and confirmed 5 matching events delivered in sequence
- Static frontend (HTML/CSS/JS) serves correctly via an absolute path, independent of the process's working directory (portability requirement)
