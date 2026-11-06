
const THRESHOLD = 5;
const WINDOW_MINUTES = 5;
const THREAT_TYPE = 'password_spraying';

async function evaluate(client, event) {
  await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
    `${THREAT_TYPE}:${event.source_ip}`
  ]);

  const windowResult = await client.query(
    `SELECT event_id, event_timestamp, username
       FROM authentication_events
      WHERE source_ip = $1::inet
        AND event_type = 'login'
        AND login_status = 'failed'
        AND event_timestamp >= $2::timestamptz
          - make_interval(mins => $3)
        AND event_timestamp <= $2::timestamptz
      ORDER BY event_timestamp ASC`,
    [event.source_ip, event.event_timestamp, WINDOW_MINUTES]
  );

  const windowEvents = windowResult.rows;
  const distinctUsernames = [
    ...new Set(windowEvents.map((row) => row.username))
  ];

  if (distinctUsernames.length < THRESHOLD) {
    return null;
  }

  const eventIds = windowEvents.map((row) => row.event_id);

  const existing = await client.query(
    `SELECT dt.threat_id
       FROM detected_threats dt
       JOIN threat_events te ON te.threat_id = dt.threat_id
      WHERE dt.threat_type = $1
        AND dt.primary_username IS NULL
        AND dt.source_ip = $2::inet
        AND te.event_id = ANY($3::uuid[])
      ORDER BY dt.detected_at ASC
      LIMIT 1`,
    [THREAT_TYPE, event.source_ip, eventIds]
  );

  let threatId;
  let action;

  if (existing.rows.length > 0) {
    threatId = existing.rows[0].threat_id;
    action = 'extended';
  } else {
    const inserted = await client.query(
      `INSERT INTO detected_threats
         (threat_type, primary_username, source_ip,
          detection_window_start, detection_window_end, event_count)
       VALUES ($1, NULL, $2::inet, $3, $4, $5)
       RETURNING threat_id`,
      [
        THREAT_TYPE,
        event.source_ip,
        windowEvents[0].event_timestamp,
        windowEvents[windowEvents.length - 1].event_timestamp,
        windowEvents.length
      ]
    );

    threatId = inserted.rows[0].threat_id;
    action = 'created';
  }

  await client.query(
    `INSERT INTO threat_events (threat_id, event_id)
     SELECT $1, UNNEST($2::uuid[])
     ON CONFLICT DO NOTHING`,
    [threatId, eventIds]
  );

  const summary = await client.query(
    `UPDATE detected_threats dt
        SET event_count = s.cnt,
            detection_window_start = s.first_ts,
            detection_window_end = s.last_ts
       FROM (
         SELECT COUNT(*)::int AS cnt,
                MIN(ae.event_timestamp) AS first_ts,
                MAX(ae.event_timestamp) AS last_ts
           FROM threat_events te
           JOIN authentication_events ae
             ON ae.event_id = te.event_id
          WHERE te.threat_id = $1
       ) s
       WHERE dt.threat_id = $1
       RETURNING dt.event_count`,
    [threatId]
  );

  return {
    threat_id: threatId,
    threat_type: THREAT_TYPE,
    action,
    event_count: summary.rows[0].event_count,
    distinct_usernames: distinctUsernames.length
  };
}

module.exports = {
  evaluate,
  THREAT_TYPE,
  THRESHOLD,
  WINDOW_MINUTES
};
