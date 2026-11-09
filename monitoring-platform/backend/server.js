
require('dotenv').config();
const express = require('express');
const cors = require('cors');
const morgan = require('morgan');
const net = require('node:net');
const pool = require('./config/db');
const crypto = require('node:crypto');
const { runDetection } = require('./services/detection');
const {
  startAlertReconciliation
} = require('./services/alertReconciliation');
const dashboardAuth = require('./services/dashboardAuth');

const app = express();
const PORT = process.env.PORT || 5000;

// Behind a hosting proxy (e.g. Render), take the client IP from
// X-Forwarded-For so the sign-in limit counts real clients. Not set locally.
if (process.env.TRUST_PROXY) {
  app.set('trust proxy', Number(process.env.TRUST_PROXY));
}

app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// Public: lets scripts and hosting platforms check the backend is running.
app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

// Dashboard sign-in (public) and session check.
app.post('/api/auth/login', dashboardAuth.login);
app.get('/api/auth/me', dashboardAuth.requireDashboardAuth, dashboardAuth.me);

// Every dashboard route below needs a signed-in administrator. Event
// ingestion (POST /api/events) keeps its own API key instead.
const requireDashboardAuth = dashboardAuth.requireDashboardAuth;

// Retrieve configured risk modifiers
app.get('/api/risk-modifiers', requireDashboardAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        modifier_code,
        description,
        weight
      FROM risk_modifiers
      ORDER BY weight DESC, modifier_code ASC
    `);

    res.json({
      total: result.rows.length,
      modifiers: result.rows
    });
  } catch (error) {
    console.error('Failed to fetch risk modifiers:', error.message);
    res.status(500).json({
      error: 'Failed to fetch risk modifiers'
    });
  }
});

// Dashboard summary. Read-only.
//
// Query parameter `range` selects the reporting period for the counts and the
// activity chart: 24h, 7d, 30d or all (default 7d). The top-level totalEvents,
// totalThreats, totalAlerts and riskDistribution fields are always all-time,
// as before, so older clients keep working.
//
// Period figures place events by event_timestamp and alerts by the end of
// their threat's detection window (when the suspicious activity happened).
// For live traffic this is effectively when the alert was raised; for
// back-dated test events it keeps the alert on the day the activity occurred.
const SUMMARY_RANGES = {
  '24h': { buckets: 24, unit: 'hour', label: 'Last 24 hours' },
  '7d': { buckets: 7, unit: 'day', label: 'Last 7 days' },
  '30d': { buckets: 30, unit: 'day', label: 'Last 30 days' },
  all: { buckets: null, unit: 'day', label: 'All time' }
};
const DISPLAY_TIME_ZONE = 'Asia/Kuala_Lumpur';

app.get('/api/dashboard/summary', requireDashboardAuth, async (req, res) => {
  const rangeKey = Object.prototype.hasOwnProperty.call(SUMMARY_RANGES, req.query.range)
    ? req.query.range
    : '7d';
  const range = SUMMARY_RANGES[rangeKey];

  try {
    // Start of the selected period, aligned to whole hours or days in the
    // display time zone so the counts match the activity chart. For example,
    // "Last 7 days" is today plus the previous 6 calendar days.
    // null means all time.
    const since = range.buckets
      ? (
          await pool.query(
            `SELECT (date_trunc($1, now() AT TIME ZONE $2)
                     - ($3 || ' ' || $1)::interval) AT TIME ZONE $2 AS since`,
            [range.unit, DISPLAY_TIME_ZONE, String(range.buckets - 1)]
          )
        ).rows[0].since
      : null;

    const [
      allTimeResult,
      riskResult,
      periodResult,
      periodRiskResult,
      threatTypeResult,
      activityResult
    ] = await Promise.all([
      pool.query(`
        SELECT
          (SELECT COUNT(*)::int FROM authentication_events) AS total_events,
          (SELECT COUNT(*)::int FROM detected_threats) AS total_threats,
          (SELECT COUNT(*)::int FROM alerts) AS total_alerts,
          (SELECT COUNT(*)::int
             FROM detected_threats t
            WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.threat_id = t.threat_id)
          ) AS pending_scoring
      `),
      pool.query(`
        SELECT
          COUNT(*) FILTER (WHERE risk_level = 'Critical')::int AS critical,
          COUNT(*) FILTER (WHERE risk_level = 'High')::int AS high,
          COUNT(*) FILTER (WHERE risk_level = 'Medium')::int AS medium,
          COUNT(*) FILTER (WHERE risk_level = 'Low')::int AS low
        FROM alerts
      `),
      pool.query(
        `
        SELECT
          (SELECT COUNT(*)::int FROM authentication_events
            WHERE $1::timestamptz IS NULL OR event_timestamp >= $1) AS events,
          (SELECT COUNT(*)::int FROM authentication_events
            WHERE login_status = 'failed'
              AND ($1::timestamptz IS NULL OR event_timestamp >= $1)) AS failed_logins,
          (SELECT COUNT(*)::int FROM detected_threats
            WHERE $1::timestamptz IS NULL OR detected_at >= $1) AS threats,
          (SELECT COUNT(*)::int FROM alerts a
             JOIN detected_threats t ON t.threat_id = a.threat_id
            WHERE $1::timestamptz IS NULL OR t.detection_window_end >= $1) AS alerts
        `,
        [since]
      ),
      pool.query(
        `
        SELECT
          COUNT(*) FILTER (WHERE risk_level = 'Critical')::int AS critical,
          COUNT(*) FILTER (WHERE risk_level = 'High')::int AS high,
          COUNT(*) FILTER (WHERE risk_level = 'Medium')::int AS medium,
          COUNT(*) FILTER (WHERE risk_level = 'Low')::int AS low,
          COUNT(*) FILTER (WHERE status = 'open')::int AS open,
          COUNT(*) FILTER (WHERE status = 'open' AND risk_level = 'Critical')::int AS open_critical
        FROM alerts a
        JOIN detected_threats t ON t.threat_id = a.threat_id
        WHERE $1::timestamptz IS NULL OR t.detection_window_end >= $1
        `,
        [since]
      ),
      pool.query(
        `
        SELECT t.threat_type, COUNT(*)::int AS alerts
        FROM alerts a
        JOIN detected_threats t ON t.threat_id = a.threat_id
        WHERE $1::timestamptz IS NULL OR t.detection_window_end >= $1
        GROUP BY t.threat_type
        `,
        [since]
      ),
      pool.query(
        `
        WITH bounds AS (
          SELECT
            date_trunc($3, COALESCE($1::timestamptz,
              (SELECT LEAST(
                 (SELECT MIN(event_timestamp) FROM authentication_events),
                 (SELECT MIN(detection_window_end) FROM detected_threats)
               )),
              now()) AT TIME ZONE $2) AS first_bucket,
            date_trunc($3, now() AT TIME ZONE $2) AS last_bucket
        ),
        buckets AS (
          SELECT generate_series(
                   GREATEST(first_bucket, last_bucket - ('119 ' || $3)::interval),
                   last_bucket,
                   ('1 ' || $3)::interval
                 ) AS bucket
          FROM bounds
        ),
        event_counts AS (
          SELECT date_trunc($3, event_timestamp AT TIME ZONE $2) AS bucket,
                 COUNT(*) FILTER (WHERE login_status = 'failed')::int AS failed,
                 COUNT(*) FILTER (WHERE login_status = 'success')::int AS succeeded
          FROM authentication_events
          WHERE event_timestamp >= (SELECT MIN(bucket) FROM buckets) AT TIME ZONE $2
          GROUP BY 1
        ),
        alert_counts AS (
          SELECT date_trunc($3, t.detection_window_end AT TIME ZONE $2) AS bucket,
                 COUNT(*)::int AS alerts
          FROM alerts a
          JOIN detected_threats t ON t.threat_id = a.threat_id
          WHERE t.detection_window_end >= (SELECT MIN(bucket) FROM buckets) AT TIME ZONE $2
          GROUP BY 1
        )
        SELECT to_char(b.bucket, 'YYYY-MM-DD"T"HH24:MI:SS') AS bucket,
               COALESCE(e.failed, 0) AS failed,
               COALESCE(e.succeeded, 0) AS succeeded,
               COALESCE(a.alerts, 0) AS alerts
        FROM buckets b
        LEFT JOIN event_counts e ON e.bucket = b.bucket
        LEFT JOIN alert_counts a ON a.bucket = b.bucket
        ORDER BY b.bucket
        `,
        [since, DISPLAY_TIME_ZONE, range.unit]
      )
    ]);

    const allTime = allTimeResult.rows[0];
    const period = periodResult.rows[0];

    res.json({
      // All-time fields (unchanged meaning).
      totalEvents: allTime.total_events,
      totalThreats: allTime.total_threats,
      totalAlerts: allTime.total_alerts,
      riskDistribution: riskResult.rows[0],

      // Threats that have no alert yet. Normally 0; the reconciliation
      // service creates the missing alerts.
      pendingScoring: allTime.pending_scoring,

      // Period fields for the selected range.
      range: {
        key: rangeKey,
        label: range.label,
        since,
        unit: range.unit,
        timeZone: DISPLAY_TIME_ZONE
      },
      period: {
        events: period.events,
        failedLogins: period.failed_logins,
        threats: period.threats,
        alerts: period.alerts,
        riskDistribution: {
          critical: periodRiskResult.rows[0].critical,
          high: periodRiskResult.rows[0].high,
          medium: periodRiskResult.rows[0].medium,
          low: periodRiskResult.rows[0].low
        },
        openAlerts: periodRiskResult.rows[0].open,
        openCritical: periodRiskResult.rows[0].open_critical,
        alertsByThreatType: Object.fromEntries(
          threatTypeResult.rows.map((row) => [row.threat_type, row.alerts])
        )
      },
      activity: activityResult.rows,
      generatedAt: new Date().toISOString()
    });
  } catch (error) {
    console.error('Failed to fetch dashboard summary:', error.message);
    res.status(500).json({
      error: 'Failed to fetch dashboard summary'
    });
  }
});

app.get('/api/alerts', requireDashboardAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT
        a.alert_id,
        a.alert_number,
        a.threat_id,
        a.base_score,
        a.modifier_total,
        modifier_data.modifier_breakdown,
        a.final_score,
        a.risk_level,
        a.is_early_warning,
        a.mitre_technique_id,
        a.mitre_technique_name,
        a.explanation,
        a.recommended_action,
        a.created_at,
        a.status,
        a.resolved_at,
        a.resolution_note,
        a.reopened_at,
        t.threat_type,
        t.primary_username,
        t.source_ip,
        t.event_count,
        t.detected_at,
        t.detection_window_start,
        t.detection_window_end
      
      FROM alerts a
      INNER JOIN detected_threats t
        ON t.threat_id = a.threat_id
      
      
LEFT JOIN LATERAL (
    SELECT COALESCE(
      json_agg(
        json_build_object(
          'modifier_code', rm.modifier_code,
          'description', rm.description,
          'weight', rm.weight
        )
        ORDER BY rm.modifier_code
      ),
      '[]'::json
    ) AS modifier_breakdown
    FROM alert_modifiers am
    JOIN risk_modifiers rm
      ON rm.modifier_code = am.modifier_code
    WHERE am.alert_id = a.alert_id
) modifier_data ON TRUE

      ORDER BY a.created_at DESC
      LIMIT 50
    `);

    res.json({
      total: result.rows.length,
      alerts: result.rows
    });
  } catch (error) {
    console.error('Failed to fetch alerts:', error.message);
    res.status(500).json({
      error: 'Failed to fetch alerts'
    });
  }
});

// Change an alert's status: resolve it (with an optional note) or reopen it.
// Requires a signed-in administrator.
const UUID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

app.patch('/api/alerts/:alertId/status', requireDashboardAuth, async (req, res) => {
  const { alertId } = req.params;
  const { status, note } = req.body || {};

  if (!UUID_PATTERN.test(alertId)) {
    return res.status(400).json({ error: 'Invalid alert id' });
  }
  if (!['open', 'resolved'].includes(status)) {
    return res.status(400).json({ error: "status must be 'open' or 'resolved'" });
  }
  if (note != null && (typeof note !== 'string' || note.length > 1000)) {
    return res.status(400).json({ error: 'note must be text of at most 1000 characters' });
  }

  try {
    const result =
      status === 'resolved'
        ? await pool.query(
            `UPDATE alerts a
                SET status = 'resolved',
                    resolved_at = now(),
                    resolution_note = NULLIF(btrim($2), ''),
                    resolved_event_count = t.event_count
               FROM detected_threats t
              WHERE a.alert_id = $1
                AND t.threat_id = a.threat_id
              RETURNING a.alert_id, a.status, a.resolved_at, a.resolution_note`,
            [alertId, note ?? '']
          )
        : await pool.query(
            `UPDATE alerts
                SET status = 'open',
                    reopened_at = now()
              WHERE alert_id = $1
              RETURNING alert_id, status, resolved_at, resolution_note`,
            [alertId]
          );

    if (result.rows.length === 0) {
      return res.status(404).json({ error: 'Alert not found' });
    }

    return res.json({ alert: result.rows[0] });
  } catch (error) {
    console.error('Failed to update alert status:', error.message);
    return res.status(500).json({ error: 'Failed to update alert status' });
  }
});

// Retrieve stored authentication events
app.get('/api/events', requireDashboardAuth, async (req, res) => {
  try {
    const result = await pool.query(`
      SELECT *
      FROM authentication_events
      ORDER BY event_timestamp DESC
      LIMIT 200
    `);

    res.json({
      total: result.rows.length,
      events: result.rows
    });
  } catch (error) {
    console.error('Failed to fetch authentication events:', error.message);

    res.status(500).json({
      error: 'Failed to fetch authentication events'
    });
  }
});
// Only accept events from clients that present the shared ingestion key.
// Fails closed: if the key is not configured, ingestion is refused.
function requireIngestApiKey(req, res, next) {
  const expected = process.env.EVENT_INGEST_API_KEY;

  if (!expected) {
    console.error('[ingestion] EVENT_INGEST_API_KEY is not configured; rejecting event.');
    return res.status(503).json({ error: 'Event ingestion is not configured' });
  }

  const provided = req.get('X-API-Key') || '';
  const providedBuf = Buffer.from(provided);
  const expectedBuf = Buffer.from(expected);

  if (
    providedBuf.length !== expectedBuf.length ||
    !crypto.timingSafeEqual(providedBuf, expectedBuf)
  ) {
    return res.status(401).json({ error: 'Invalid or missing API key' });
  }

  return next();
}
// Receive and store authentication events
app.post('/api/events', requireIngestApiKey, async (req, res) => {
  const {
    timestamp,
    event_type,
    login_status,
    username,
    user_role,
    source_ip,
    device_id
  } = req.body;

  
  // Validate required fields and types
  if (
    typeof timestamp !== 'string' ||
    timestamp.trim() === '' ||
    typeof username !== 'string' ||
    username.trim() === '' ||
    !['login', 'password_reset'].includes(event_type) ||
    !['standard', 'privileged'].includes(user_role) ||
    typeof source_ip !== 'string' ||
    source_ip.trim() === ''
  ) {
    return res.status(400).json({
      error: 'Invalid or missing authentication event fields'
    });
  }

  // Validate login status against event type
  if (
    (event_type === 'login' &&
      !['success', 'failed'].includes(login_status)) ||
    (event_type === 'password_reset' && login_status != null)
  ) {
    return res.status(400).json({
      error: 'Invalid login_status for event_type'
    });
  }

  // Require an ISO 8601 timestamp with an explicit timezone
  const isoTimestampPattern =
    /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;

  const eventDate = new Date(timestamp);

  if (
    !isoTimestampPattern.test(timestamp) ||
    Number.isNaN(eventDate.getTime())
  ) {
    return res.status(400).json({
      error: 'timestamp must be a valid ISO 8601 date with timezone'
    });
  }

  // Validate IPv4 or IPv6 using Node.js built-in utilities
  

  if (net.isIP(source_ip.trim()) === 0) {
    return res.status(400).json({
      error: 'source_ip must be a valid IPv4 or IPv6 address'
    });
  }

  try {

    const knownDeviceResult = device_id
      ? await pool.query(
        `SELECT 1
           FROM authentication_events
          WHERE username = $1
            AND device_id = $2
            AND event_type = 'login'
            AND login_status = 'success'
          LIMIT 1`,
        [username, device_id]
      )
      : { rows: [] };

    const isKnownDevice = knownDeviceResult.rows.length > 0;

    // Normal working hours: Monday-Friday, 9:00 AM to 5:00 PM Malaysia time.
    // 9:00 AM is included; 5:00 PM is considered off-hours.
    const eventHour = Number(
      new Intl.DateTimeFormat('en-GB', {
        timeZone: 'Asia/Kuala_Lumpur',
        hour: '2-digit',
        hourCycle: 'h23'
      }).format(eventDate)
    );

    const eventDay = new Intl.DateTimeFormat('en-US', {
      timeZone: 'Asia/Kuala_Lumpur',
      weekday: 'short'
    }).format(eventDate);

    const isWeekday = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri'].includes(eventDay);

    const isOffHours =
      !isWeekday ||
      eventHour < 9 ||
      eventHour >= 17;

    const query = `
    INSERT INTO authentication_events (
      event_timestamp,
      event_type,
      login_status,
      username,
      user_role,
      source_ip,
      device_id,
      is_known_device,
      is_off_hours
    )
        VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        RETURNING
      event_id,
      event_timestamp,
      event_type,
      login_status,
      username,
      user_role,
      source_ip,
      device_id,
      is_known_device,
      is_off_hours
  `;

    const values = [
      eventDate.toISOString(),
      event_type,
      login_status ?? null,
      username,
      user_role,
      source_ip,
      device_id ?? null,
      isKnownDevice,
      isOffHours
    ];

    const result = await pool.query(query, values);
    const storedEvent = result.rows[0];

    const detections = await runDetection(storedEvent);


    return res.status(201).json({
      message: 'Authentication event stored successfully',
      event: storedEvent,
      detections
    });
  } catch (error) {
    console.error('Failed to store authentication event:', error.message);

    return res.status(500).json({
      error: 'Failed to store authentication event'
    });
  }
});

// Handle malformed JSON and other Express middleware errors
app.use((err, req, res, next) => {
  if (err instanceof SyntaxError && err.status === 400 && 'body' in err) {
    return res.status(400).json({
      error: 'Invalid JSON request body'
    });
  }

  console.error('Unhandled middleware error:', err.message);

  return res.status(500).json({
    error: 'Internal server error'
  });
});

app.listen(PORT, () => {
  console.log(
    `Monitoring Platform backend running on http://localhost:${PORT}`
  );

  startAlertReconciliation();
});