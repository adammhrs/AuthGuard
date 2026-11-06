# AuthGuard evaluation kit

Two separate pieces of work, kept apart on purpose:

| Database | Role | What happens to it |
|---|---|---|
| `auth_monitoring` | Development and historical record | **Read only.** Inventoried and classified, never modified. |
| `authguard_eval` | Controlled experiment | Recreated from `schema.sql` before every official run. |

Put this `evaluation` folder in the project root (next to `docker-compose.yml`). Run every command from the project root. If Windows blocks scripts, the `-ExecutionPolicy Bypass` form shown below runs a single script without changing any system setting.

## Contents

| File | Purpose |
|---|---|
| `inventory/inventory_auth_monitoring.sql` | Read-only inventory queries for `auth_monitoring` |
| `run-inventory.ps1` | Runs the inventory as `authguard_reader` and copies the CSVs to `inventory\output_<date>\` |
| `scenarios.json` | The 27 controlled scenarios and their expected outcomes |
| `run-scenarios.js` | Runner, executed inside the backend container |
| `reset-eval-db.ps1` | Recreates `authguard_eval` only, then starts the backend in evaluation mode |
| `run-evaluation.ps1` | Copies the kit into the backend container, runs the scenarios, copies results back |

## Step 1: inventory `auth_monitoring` (read-only)

```powershell
powershell -ExecutionPolicy Bypass -File .\evaluation\run-inventory.ps1
```

Check that `session_read_only` is `on`. The CSVs describe every event, user, threat and alert, with hints:

- `skew_seconds` / `origin_hint`: the monitored app stamps events with the current time, so a large gap between `received_at` and `event_timestamp` means the timestamp came from a script or API call.
- `alert_timing_hint`: an alert created long after its threat is consistent with recovery by reconciliation.

These are hints, not conclusions. The classification is decided afterwards and recorded outside the database.

## Step 2: official evaluation run

```powershell
powershell -ExecutionPolicy Bypass -File .\evaluation\reset-eval-db.ps1
powershell -ExecutionPolicy Bypass -File .\evaluation\run-evaluation.ps1 -Label run1
powershell -ExecutionPolicy Bypass -File .\evaluation\reset-eval-db.ps1
powershell -ExecutionPolicy Bypass -File .\evaluation\run-evaluation.ps1 -Label run2 -Compare run1
```

The second pair proves reproducibility: the results files contain no UUIDs, alert numbers or creation times, so two runs on freshly reset databases must be identical.

Results land in `evaluation\results\`:

- `results_<label>.csv`: one row per scenario, expected vs actual detection, score, level and modifiers, PASS or FAIL.
- `threats_<label>.csv`: every detected threat with its window, scores, modifiers and MITRE technique.
- `summary_<label>.txt`: pass counts, database totals, integrity checks and informal per-event timings.

When finished, return to development mode with `docker compose up -d monitoring-backend`.

## Safety guards

- `reset-eval-db.ps1` can only drop `authguard_eval`. It compares `auth_monitoring` row counts before and after and reports a failure if they differ.
- `run-evaluation.ps1` refuses to run unless the backend reports `DB_NAME=authguard_eval`, and refuses to overwrite an existing label unless `-Overwrite` is given.
- `run-scenarios.js` checks the database name both from the environment and from the live connection, refuses a non-empty database, and refuses scenarios that share usernames or IPs.

## Scenario conventions

- Usernames `eval_<scenario>_...`, device IDs `eval-dev-...`, IPs from the RFC 5737 documentation ranges.
- Timestamps are fixed: Monday 5 October 2026 (working hours) and Saturday 10 October 2026 (off-hours), +08:00.
- Events are sent through the real ingestion API with the API key, in chronological order within each scenario.
