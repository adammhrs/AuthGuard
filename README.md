## Risk Scoring

AuthGuard uses a hybrid risk-based scoring model to prioritize detected authentication threats.

**Final Risk Score = Base Score + Applicable Contextual Modifiers**

The final score is capped at 100.

### Base Scores

| Threat Type | Base Score |
|---|---:|
| Failed Login Burst | 20 |
| Brute Force | 70 |
| Password Spraying | 70 |
| Suspicious Privileged Login | 75 |

### Contextual Modifiers

| Modifier | Weight |
|---|---:|
| Privileged account | +20 |
| Multiple source IPs | +15 |
| Off hours login | +10 |
| Unknown device | +10 |

Only applicable modifiers are added to a threat's base score. Certain intrinsic attributes are excluded from additional scoring where they are already part of the detection rule.

### Risk Classification

| Risk Level | Score Range |
|---|---:|
| Low | 0–24 |
| Medium | 25–49 |
| High | 50–74 |
| Critical | 75–100 |

Failed Login Burst is treated as an early warning indicator rather than a confirmed attack.

Password reset after failures is not currently active as a scoring modifier.

See `docs/database-schema.md` for the relational database design.

## Demo accounts

The **monitored app** (`monitored-app/`) is a controlled simulation used to generate authentication events for AuthGuard to analyse. Its accounts (`admin`, `itmanager`, `alice`, `bob`, `charlie`, `david`, `eve`) are **fictional demo accounts**. Their passwords are intentionally included in the code (`backend/data/accounts.js` and `frontend/js/app.js`) so the Scenario Runner can demonstrate real successful logins, such as the Suspicious Privileged Login rule.

These passwords protect nothing real. The monitoring dashboard's administrator login, the database connection and all API keys are **not** stored in this repository; they are set through environment variables (see the `.env.example` files).
