-- ============================================================================
-- AuthGuard: READ-ONLY inventory of the development database (auth_monitoring)
--
-- Purpose: list every record with the evidence needed to decide whether it
-- came from manual use of the monitored application or from scripted/API
-- testing, before any figure from this database is reported.
--
-- Run as the read-only role (authguard_reader). That role's sessions are
-- read-only, so this script cannot change anything. Output: CSV files
-- written to /tmp/inventory inside the database container (client side).
--
-- The "hint" columns are heuristics, not conclusions. Classification is
-- decided by the project owner afterwards.
-- ============================================================================

\set ON_ERROR_STOP on
\pset footer off

-- 0. Run context: proves which database was inventoried and that the session was read-only
\o /tmp/inventory/00_run_context.csv
SELECT current_database()                         AS database,
       current_user                               AS connected_as,
       current_setting('transaction_read_only')   AS session_read_only,
       to_char(now() AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS inventory_taken_myt,
       (SELECT count(*) FROM authentication_events) AS events,
       (SELECT count(*) FROM detected_threats)      AS threats,
       (SELECT count(*) FROM threat_events)         AS threat_event_links,
       (SELECT count(*) FROM alerts)                AS alerts,
       (SELECT count(*) FROM alert_modifiers)       AS alert_modifiers;

-- 1. Every authentication event, oldest arrival first
--    skew_seconds = received_at - event_timestamp. The monitored app stamps
--    events with the current time, so its events have a skew of a few
--    seconds at most. A large skew means the timestamp was supplied by a
--    script or API call (backdated or future-dated).
\o /tmp/inventory/01_events.csv
SELECT e.event_id,
       to_char(e.received_at     AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS received_myt,
       to_char(e.event_timestamp AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS event_time_myt,
       round(EXTRACT(EPOCH FROM (e.received_at - e.event_timestamp)))::int AS skew_seconds,
       e.username, e.user_role, e.event_type, e.login_status,
       host(e.source_ip) AS source_ip, e.device_id,
       e.is_known_device, e.is_off_hours,
       COALESCE((SELECT string_agg(t.threat_type, ' + ' ORDER BY t.threat_type)
                   FROM threat_events te JOIN detected_threats t ON t.threat_id = te.threat_id
                  WHERE te.event_id = e.event_id), '') AS linked_threats,
       CASE
         WHEN e.username ~* '(test|^c2_|boundary|^eval_)' OR e.device_id ~* 'test' THEN 'synthetic_test_name_or_device'
         WHEN abs(EXTRACT(EPOCH FROM (e.received_at - e.event_timestamp))) > 60 THEN 'scripted_timestamp'
         ELSE 'live_timestamp'
       END AS origin_hint
  FROM authentication_events e
 ORDER BY e.received_at, e.event_timestamp;

-- 2. One row per username
\o /tmp/inventory/02_users.csv
SELECT e.username,
       string_agg(DISTINCT e.user_role, '/') AS roles,
       count(*) AS events,
       count(*) FILTER (WHERE e.login_status = 'failed')   AS failed,
       count(*) FILTER (WHERE e.login_status = 'success')  AS success,
       count(*) FILTER (WHERE e.event_type = 'password_reset') AS password_resets,
       to_char(min(e.received_at) AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI') AS first_received_myt,
       to_char(max(e.received_at) AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI') AS last_received_myt,
       count(*) FILTER (WHERE abs(EXTRACT(EPOCH FROM (e.received_at - e.event_timestamp))) > 60) AS scripted_timestamp_events,
       count(DISTINCT e.device_id) AS devices,
       string_agg(DISTINCT COALESCE(e.device_id, '(none)'), '; ') AS device_ids,
       count(DISTINCT e.source_ip) AS source_ips,
       string_agg(DISTINCT host(e.source_ip), '; ') AS source_ip_list,
       (SELECT count(DISTINCT te.threat_id)
          FROM threat_events te JOIN authentication_events e2 ON e2.event_id = te.event_id
         WHERE e2.username = e.username) AS threats_linked,
       CASE
         WHEN e.username ~* '(test|^c2_|boundary|^eval_)' THEN 'synthetic_test_name'
         WHEN bool_or(e.device_id ~* 'test') THEN 'mixed: some synthetic test devices'
         WHEN count(*) FILTER (WHERE abs(EXTRACT(EPOCH FROM (e.received_at - e.event_timestamp))) > 60) = count(*) THEN 'all events scripted'
         WHEN count(*) FILTER (WHERE abs(EXTRACT(EPOCH FROM (e.received_at - e.event_timestamp))) > 60) > 0 THEN 'mixed: live and scripted'
         ELSE 'all live timestamps'
       END AS origin_hint
  FROM authentication_events e
 GROUP BY e.username
 ORDER BY min(e.received_at);

-- 3. Every threat with its alert
--    alert_delay_seconds = alert created_at - threat detected_at. Live
--    scoring creates the alert within about a second; a large delay is
--    consistent with an alert created later by reconciliation, or by a rescore
--    that reinserted it. It is evidence, not proof.
\o /tmp/inventory/03_threats.csv
SELECT t.threat_id,
       t.threat_type,
       t.primary_username,
       host(t.source_ip) AS source_ip,
       t.event_count,
       (SELECT count(*) FROM threat_events te WHERE te.threat_id = t.threat_id) AS linked_events,
       (SELECT string_agg(DISTINCT ae.username, '; ')
          FROM threat_events te JOIN authentication_events ae ON ae.event_id = te.event_id
         WHERE te.threat_id = t.threat_id) AS linked_usernames,
       (SELECT string_agg(DISTINCT COALESCE(ae.device_id, '(none)'), '; ')
          FROM threat_events te JOIN authentication_events ae ON ae.event_id = te.event_id
         WHERE te.threat_id = t.threat_id) AS linked_devices,
       to_char(t.detection_window_start AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS window_start_myt,
       to_char(t.detection_window_end   AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS window_end_myt,
       round(EXTRACT(EPOCH FROM (t.detection_window_end - t.detection_window_start)))::int AS window_seconds,
       to_char(t.detected_at AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS detected_myt,
       a.alert_number,
       a.base_score, a.modifier_total, a.final_score, a.risk_level,
       COALESCE((SELECT string_agg(am.modifier_code, '+' ORDER BY am.modifier_code)
                   FROM alert_modifiers am WHERE am.alert_id = a.alert_id), '') AS modifiers,
       to_char(a.created_at AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS alert_created_myt,
       round(EXTRACT(EPOCH FROM (a.created_at - t.detected_at)))::int AS alert_delay_seconds,
       CASE WHEN a.alert_id IS NULL THEN 'NO ALERT'
            WHEN a.created_at - t.detected_at > interval '120 seconds' THEN 'alert created later'
            ELSE 'alert created with detection' END AS alert_timing_hint,
       CASE WHEN t.threat_id = 'e993c3cc-7743-404e-ab58-84822b366b5b' THEN 'known anomaly: 3 SPL logins across ~20 days (earlier implementation)'
            ELSE '' END AS known_note
  FROM detected_threats t
  LEFT JOIN alerts a ON a.threat_id = t.threat_id
 ORDER BY t.detected_at;

-- 4. Activity by day (shows the development and testing sessions)
\o /tmp/inventory/04_activity_by_day.csv
SELECT d.day_myt,
       COALESCE(ev.events, 0)  AS events_received,
       COALESCE(ev.users, 0)   AS distinct_users,
       COALESCE(ev.scripted, 0) AS scripted_timestamp_events,
       COALESCE(th.threats, 0) AS threats_detected,
       COALESCE(al.alerts, 0)  AS alerts_created
  FROM (SELECT DISTINCT (received_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date AS day_myt FROM authentication_events
        UNION SELECT DISTINCT (detected_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date FROM detected_threats
        UNION SELECT DISTINCT (created_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date FROM alerts) d
  LEFT JOIN (SELECT (received_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date AS day_myt,
                    count(*) AS events, count(DISTINCT username) AS users,
                    count(*) FILTER (WHERE abs(EXTRACT(EPOCH FROM (received_at - event_timestamp))) > 60) AS scripted
               FROM authentication_events GROUP BY 1) ev USING (day_myt)
  LEFT JOIN (SELECT (detected_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date AS day_myt, count(*) AS threats
               FROM detected_threats GROUP BY 1) th USING (day_myt)
  LEFT JOIN (SELECT (created_at AT TIME ZONE 'Asia/Kuala_Lumpur')::date AS day_myt, count(*) AS alerts
               FROM alerts GROUP BY 1) al USING (day_myt)
 ORDER BY d.day_myt;

\o
\echo 'Inventory complete: files written to /tmp/inventory'
