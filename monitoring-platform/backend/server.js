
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

const app = express();
const PORT = process.env.PORT || 5000;

app.use(cors());
app.use(express.json());
app.use(morgan('dev'));

// Retrieve configured risk modifiers
app.get('/api/risk-modifiers', async (req, res) => {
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

app.get('/api/dashboard/summary', async (req, res) => {
  try {
    const [eventsResult, threatsResult, alertsResult, riskResult] =
      await Promise.all([
        pool.query(
          'SELECT COUNT(*)::int AS total_events FROM authentication_events'
        ),
        pool.query(
          'SELECT COUNT(*)::int AS total_threats FROM detected_threats'
        ),
        pool.query(
          'SELECT COUNT(*)::int AS total_alerts FROM alerts'
        ),
        pool.query(`
          SELECT
            COUNT(*) FILTER (WHERE risk_level = 'Critical')::int AS critical,
            COUNT(*) FILTER (WHERE risk_level = 'High')::int AS high,
            COUNT(*) FILTER (WHERE risk_level = 'Medium')::int AS medium,
            COUNT(*) FILTER (WHERE risk_level = 'Low')::int AS low
          FROM alerts
        `)
      ]);

    res.json({
      totalEvents: eventsResult.rows[0].total_events,
      totalThreats: threatsResult.rows[0].total_threats,
      totalAlerts: alertsResult.rows[0].total_alerts,
      riskDistribution: riskResult.rows[0]
    });
  } catch (error) {
    console.error('Failed to fetch dashboard summary:', error.message);
    res.status(500).json({
      error: 'Failed to fetch dashboard summary'
    });
  }
});



app.get('/api/alerts', async (req, res) => {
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
        t.threat_type,
        t.primary_username,
        t.source_ip,
        t.event_count,
        t.detected_at
      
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

// Retrieve stored authentication events
app.get('/api/events', async (req, res) => {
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