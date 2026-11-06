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
