-- ============================================================================
-- Authentication Security Monitoring Platform — Database Schema
-- Project: A Lightweight Risk-Based Authentication Security Monitoring and
--          Early Warning System for Resource-Constrained Organisations
--
-- Design notes (do not restructure without flagging to the project owner):
--   1. authentication_events is the raw Authentication Event Repository.
--   2. detected_threats records DETECTION ENGINE output only (which rule
--      fired, on which events). It holds no risk-scoring information —
--      detection and risk scoring are kept as separate responsibilities
--      per the approved architecture.
--   3. alerts is generated from a detected_threats row and holds the
--      Hybrid Risk-Based Alert Prioritisation output (base score, final
--      score, risk level) plus MITRE ATT&CK mapping and recommended action.
--   4. risk_modifiers is a reference/lookup table of the 5 approved
--      contextual modifiers and their fixed weights — kept as data rather
--      than hardcoded in application logic, so the model stays transparent
--      and configurable (per project requirement).
--   5. alert_modifiers is a join table recording exactly which modifiers
--      were triggered on a given alert — required for explainability
--      ("triggered modifiers" must be visible on the dashboard).
--   6. threat_events links a detected_threats row to every
--      authentication_events row that contributed evidence to it — this
--      preserves the "relevant authentication context" required for
--      explainable alerts.
-- ============================================================================

-- ----------------------------------------------------------------------------
-- 1. AUTHENTICATION EVENTS
-- Raw events received from the Monitored Environment via the REST API.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS authentication_events (
    event_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    event_timestamp TIMESTAMPTZ NOT NULL,
    event_type      VARCHAR(30) NOT NULL
                        CHECK (event_type IN ('login', 'password_reset')),
    login_status    VARCHAR(20)
                        CHECK (login_status IN ('success', 'failed')),
    username        VARCHAR(100) NOT NULL,
    user_role       VARCHAR(20) NOT NULL DEFAULT 'standard'
                        CHECK (user_role IN ('standard', 'privileged')),
    source_ip       INET NOT NULL,
    device_id       VARCHAR(100),

    -- Contextual flags evaluated at ingestion time (used later by the risk
    -- engine's contextual modifiers — Phase 6). Stored on the event itself
    -- because they describe the circumstances of THIS event, not a derived
    -- judgement about a threat.
    is_off_hours       BOOLEAN NOT NULL DEFAULT FALSE,
    is_known_device     BOOLEAN NOT NULL DEFAULT TRUE,

    received_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_login_status_matches_type
        CHECK (
            (event_type = 'login' AND login_status IS NOT NULL)
            OR (event_type = 'password_reset')
        )
);

-- Sequence-based detection constantly queries "recent events for this
-- username / this source IP within the last N minutes" — index accordingly.
CREATE INDEX IF NOT EXISTS idx_auth_events_username_time
    ON authentication_events (username, event_timestamp);

CREATE INDEX IF NOT EXISTS idx_auth_events_ip_time
    ON authentication_events (source_ip, event_timestamp);

CREATE INDEX IF NOT EXISTS idx_auth_events_type_status_time
    ON authentication_events (event_type, login_status, event_timestamp);


-- ----------------------------------------------------------------------------
-- 2. DETECTED THREATS
-- Output of the Rule-Based / Sequence-Based Detection Engine (Phase 5).
-- Mandatory detection conditions ONLY — no risk scoring here.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detected_threats (
    threat_id       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    threat_type     VARCHAR(40) NOT NULL
                        CHECK (threat_type IN (
                            'failed_login_burst',
                            'brute_force',
                            'password_spraying',
                            'suspicious_privileged_login'
                        )),

    -- The "core" identity the rule matched against, e.g. the targeted
    -- username for Failed Login Burst / Brute Force / Suspicious Privileged
    -- Login, or the source IP for Password Spraying. Kept generic so the
    -- same table serves all four profiles without four separate tables.
    primary_username VARCHAR(100),
    source_ip        INET,

    detection_window_start TIMESTAMPTZ NOT NULL,
    detection_window_end   TIMESTAMPTZ NOT NULL,
    event_count             INTEGER NOT NULL,

    detected_at     TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_window_valid
        CHECK (detection_window_end >= detection_window_start)
);

CREATE INDEX IF NOT EXISTS idx_detected_threats_type_time
    ON detected_threats (threat_type, detected_at);


-- ----------------------------------------------------------------------------
-- 3. THREAT_EVENTS (join table)
-- Which authentication_events rows are the evidence behind a detected threat.
-- Preserves "relevant authentication context" for explainability.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS threat_events (
    threat_id   UUID NOT NULL REFERENCES detected_threats (threat_id) ON DELETE CASCADE,
    event_id    UUID NOT NULL REFERENCES authentication_events (event_id) ON DELETE CASCADE,
    PRIMARY KEY (threat_id, event_id)
);


-- ----------------------------------------------------------------------------
-- 4. RISK MODIFIERS (reference/lookup table)
-- The 5 approved contextual modifiers and their fixed weights.
-- Stored as data (not hardcoded) so the model stays transparent/configurable,
-- while the actual weight VALUES remain the approved ones (do not change
-- without flagging — see project handoff doc).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS risk_modifiers (
    modifier_code   VARCHAR(40) PRIMARY KEY,
    description     TEXT NOT NULL,
    weight          INTEGER NOT NULL
);

INSERT INTO risk_modifiers (modifier_code, description, weight) VALUES
    ('privileged_account',    'Privileged/admin account involved',                    20),
    ('multiple_source_ips',   'Multiple source IP addresses observed for the account', 15),
    ('off_hours_login',       'Login occurred during off-hours',                       10),
    ('unknown_device',        'Login from an unknown/unrecognised device',             10),
    ('password_reset_after_failures', 'Password reset performed after repeated login failures', 10)
ON CONFLICT (modifier_code) DO NOTHING;


-- ----------------------------------------------------------------------------
-- 5. ALERTS
-- Output of the Hybrid Risk-Based Alert Prioritisation Model (Phase 6) plus
-- MITRE ATT&CK mapping and recommended action (Phase 7 enrichment).
-- One alert per detected threat.
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alerts (
    alert_id        UUID PRIMARY KEY DEFAULT gen_random_uuid(),
    threat_id       UUID NOT NULL UNIQUE REFERENCES detected_threats (threat_id) ON DELETE CASCADE,

    -- Base score is fixed per threat_type (Failed Login Burst=20,
-- Brute Force=70, Password Spraying=70, Suspicious Privileged Login=75).
-- The authoritative values are BASE_SCORES in services/riskScoring/index.js;
-- this comment is informational only.
    -- Stored on the alert row (not re-derived) so historical alerts remain
    -- accurate even if the approved base scores are revisited later.
    base_score      INTEGER NOT NULL CHECK (base_score BETWEEN 0 AND 100),
    modifier_total  INTEGER NOT NULL DEFAULT 0,
    final_score     INTEGER NOT NULL CHECK (final_score BETWEEN 0 AND 100),

    risk_level      VARCHAR(10) NOT NULL
                        CHECK (risk_level IN ('Low', 'Medium', 'High', 'Critical')),

    -- Early Warning distinction: Failed Login Burst alerts are flagged
    -- as an early warning indicator rather than a confirmed attack.
    is_early_warning BOOLEAN NOT NULL DEFAULT FALSE,

    mitre_technique_id   VARCHAR(20),
    mitre_technique_name VARCHAR(150),

    explanation         TEXT,
    recommended_action   TEXT,

    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),

    CONSTRAINT chk_final_score_ge_base
        CHECK (final_score >= base_score OR final_score = 100)
);

CREATE INDEX IF NOT EXISTS idx_alerts_risk_level_time
    ON alerts (risk_level, created_at);


-- ----------------------------------------------------------------------------
-- 5a. ALERT DISPLAY NUMBER (added after initial deployment)
-- Human-readable sequential alert number shown on the dashboard.
-- Written idempotently: creates the objects on a fresh database and is a
-- no-op on a database that already has them.
-- ----------------------------------------------------------------------------
CREATE SEQUENCE IF NOT EXISTS alerts_display_id_seq;

ALTER TABLE alerts
    ADD COLUMN IF NOT EXISTS alert_number BIGINT
        DEFAULT nextval('alerts_display_id_seq'::regclass);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname  = 'alerts_alert_number_unique'
           AND conrelid = 'alerts'::regclass
    ) THEN
        ALTER TABLE alerts
            ADD CONSTRAINT alerts_alert_number_unique UNIQUE (alert_number);
    END IF;
END
$$;

-- ----------------------------------------------------------------------------
-- 5b. Alert status (added after the controlled evaluation)
-- An administrator can mark an alert as resolved, with an optional note.
-- resolved_event_count stores the threat's event count at that moment, so
-- the scoring service can reopen the alert if more events join the threat
-- later (the attack is continuing). Idempotent: safe to run again on an
-- existing database; existing alerts start as 'open'.
-- ----------------------------------------------------------------------------
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS status VARCHAR(10) NOT NULL DEFAULT 'open';
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_at TIMESTAMPTZ;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolution_note TEXT;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS resolved_event_count INTEGER;
ALTER TABLE alerts ADD COLUMN IF NOT EXISTS reopened_at TIMESTAMPTZ;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
         WHERE conname  = 'alerts_status_check'
           AND conrelid = 'alerts'::regclass
    ) THEN
        ALTER TABLE alerts
            ADD CONSTRAINT alerts_status_check CHECK (status IN ('open', 'resolved'));
    END IF;
END
$$;

CREATE INDEX IF NOT EXISTS idx_alerts_status ON alerts (status);

-- ----------------------------------------------------------------------------
-- 6. ALERT_MODIFIERS (join table)
-- Records exactly which contextual modifiers were triggered on a given
-- alert. Required so the dashboard can explain "why is this score this
-- high" (explainability requirement).
-- ----------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS alert_modifiers (
    alert_id        UUID NOT NULL REFERENCES alerts (alert_id) ON DELETE CASCADE,
    modifier_code   VARCHAR(40) NOT NULL REFERENCES risk_modifiers (modifier_code),
    PRIMARY KEY (alert_id, modifier_code)
);
