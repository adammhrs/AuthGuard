
const THREAT_TYPE = 'suspicious_privileged_login';

async function evaluate(client, event) {
  if (
    event.event_type !== 'login' ||
    event.login_status !== 'success' ||
    event.user_role !== 'privileged' ||
    event.is_known_device !== false
  ) {
    return null;
  }

  await client.query(
    'SELECT pg_advisory_xact_lock(hashtext($1))',
    [`${THREAT_TYPE}:${event.event_id}`]
  );

  // Each qualifying suspicious login event creates its own threat.
  // This prevents a new login from reusing an older threat for the
  // same username and source IP.
  const inserted = await client.query(
    `INSERT INTO detected_threats
       (threat_type, primary_username, source_ip,
        detection_window_start, detection_window_end, event_count)
     VALUES ($1, $2, $3::inet, $4, $4, 1)
     RETURNING threat_id`,
    [
      THREAT_TYPE,
      event.username,
      event.source_ip,
      event.event_timestamp
    ]
  );

  const threatId = inserted.rows[0].threat_id;

  await client.query(
    `INSERT INTO threat_events (threat_id, event_id)
     VALUES ($1, $2)
     ON CONFLICT DO NOTHING`,
    [threatId, event.event_id]
  );

  return {
    threat_id: threatId,
    threat_type: THREAT_TYPE,
    action: 'created',
    event_count: 1
  };
}

module.exports = {
  evaluate,
  THREAT_TYPE
};
