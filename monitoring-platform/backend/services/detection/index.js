const pool = require('../../config/db');
const { scoreThreat } = require('../riskScoring');

const failedLoginBurst = require('./rules/failedLoginBurst');
const bruteForce = require('./rules/bruteForce');
const passwordSpraying = require('./rules/passwordSpraying');
const suspiciousPrivilegedLogin = require('./rules/suspiciousPrivilegedLogin');

const DETECTION_RULES = [
  { name: 'failed_login_burst', rule: failedLoginBurst },
  { name: 'brute_force', rule: bruteForce },
  { name: 'password_spraying', rule: passwordSpraying },
  {
    name: 'suspicious_privileged_login',
    rule: suspiciousPrivilegedLogin
  }
];

async function runDetection(event) {
  const detections = [];

  const isFailedLogin =
    event.event_type === 'login' &&
    event.login_status === 'failed';

  const isSuccessfulPrivilegedLogin =
    event.event_type === 'login' &&
    event.login_status === 'success' &&
    event.user_role === 'privileged';

  if (!isFailedLogin && !isSuccessfulPrivilegedLogin) {
    return detections;
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    for (const { name, rule } of DETECTION_RULES) {
      await client.query('SAVEPOINT rule_sp');

      try {
        const result = await rule.evaluate(client, event);

        await client.query('RELEASE SAVEPOINT rule_sp');

        if (result) {
          detections.push(result);
        }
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
    console.error(
      '[detection] Detection transaction failed:',
      err.message
    );
    return [];
  } finally {
    client.release();
  }

  for (const detection of detections) {
    if (!detection.threat_id) {
      console.error(
        '[risk scoring] Detection has no threat_id; skipping scoring.'
      );
      continue;
    }

    try {
      const alert = await scoreThreat(detection.threat_id);
      detection.alert = alert;
    } catch (err) {
      console.error(
        `[risk scoring] Failed for threat ${detection.threat_id}:`,
        err.message
      );
      detection.scoring_error = 'Risk scoring failed';
    }
  }

  return detections;
}

module.exports = { runDetection };