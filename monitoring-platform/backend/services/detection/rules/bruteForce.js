
const { persistThreat } = require('../persistThreat');

const THRESHOLD = 5;
const WINDOW_MINUTES = 5;
const THREAT_TYPE = 'brute_force';

async function evaluate(client, event) {
  await client.query('SELECT pg_advisory_xact_lock(hashtext($1))', [
    `${THREAT_TYPE}:${event.username}:${event.source_ip}`
  ]);

  const windowResult = await client.query(
    `SELECT event_id, event_timestamp
       FROM authentication_events
      WHERE username = $1
        AND source_ip = $2::inet
        AND event_type = 'login'
        AND login_status = 'failed'
        AND event_timestamp >= $3::timestamptz - make_interval(mins => $4)
        AND event_timestamp <= $3::timestamptz
      ORDER BY event_timestamp ASC`,
    [
      event.username,
      event.source_ip,
      event.event_timestamp,
      WINDOW_MINUTES
    ]
  );

  if (windowResult.rows.length < THRESHOLD) {
    return null;
  }

  return persistThreat(client, {
    threatType: THREAT_TYPE,
    username: event.username,
    sourceIp: event.source_ip,
    windowEvents: windowResult.rows
  });
}

module.exports = {
  evaluate,
  THREAT_TYPE,
  THRESHOLD,
  WINDOW_MINUTES
};
