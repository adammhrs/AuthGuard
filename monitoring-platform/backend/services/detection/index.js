
const pool = require('../../config/db');
const failedLoginBurst = require('./rules/failedLoginBurst');
const bruteForce = require('./rules/bruteForce');

const FAILED_LOGIN_RULES = [
  { name: 'failed_login_burst', rule: failedLoginBurst },
  { name: 'brute_force', rule: bruteForce }
];

async function runDetection(event) {
  const detections = [];

  const isFailedLogin =
    event.event_type === 'login' &&
    event.login_status === 'failed';

  if (!isFailedLogin) return detections;

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    for (const { name, rule } of FAILED_LOGIN_RULES) {
      await client.query('SAVEPOINT rule_sp');

      try {
        const result = await rule.evaluate(client, event);

        await client.query('RELEASE SAVEPOINT rule_sp');

        if (result) detections.push(result);
      } catch (err) {
        await client.query('ROLLBACK TO SAVEPOINT rule_sp');

        console.error(
          `[detection] Rule "${name}" failed:`,
          err.message
        );
      }
    }

    await client.query('COMMIT');
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('[detection] Detection transaction failed:', err.message);
    return [];
  } finally {
    client.release();
  }

  return detections;
}

module.exports = { runDetection };
