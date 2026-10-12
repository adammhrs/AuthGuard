
async function persistThreat(client, {
  threatType,
  username,
  sourceIp,
  windowEvents
}) {
  const eventIds = windowEvents.map((event) => event.event_id);

  const existing = await client.query(
    `SELECT dt.threat_id
       FROM detected_threats dt
       JOIN threat_events te ON te.threat_id = dt.threat_id
      WHERE dt.threat_type = $1
        AND dt.primary_username IS NOT DISTINCT FROM $2
        AND dt.source_ip IS NOT DISTINCT FROM $3::inet
        AND te.event_id = ANY($4::uuid[])
      ORDER BY dt.detected_at ASC
      LIMIT 1`,
    [threatType, username, sourceIp, eventIds]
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
       VALUES ($1, $2, $3::inet, $4, $5, $6)
       RETURNING threat_id`,
      [
        threatType,
        username,
        sourceIp,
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
    threat_type: threatType,
    action,
    event_count: summary.rows[0].event_count
  };
}

module.exports = { persistThreat };
