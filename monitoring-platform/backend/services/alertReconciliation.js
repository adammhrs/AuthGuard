
const pool = require('../config/db');
const { scoreThreat } = require('./riskScoring');

const RECONCILIATION_INTERVAL_MS = 60 * 1000;
const MAX_BATCH_SIZE = 50;

// PostgreSQL advisory lock identifiers.
// These prevent multiple reconciliation workers from running together.
const LOCK_CLASS_ID = 741205;
const LOCK_OBJECT_ID = 1;

async function reconcileOrphanAlerts() {
  const client = await pool.connect();
  let lockAcquired = false;

  const summary = {
    processed: 0,
    recovered: 0,
    failed: 0
  };

  try {
    const lockResult = await client.query(
      'SELECT pg_try_advisory_lock($1, $2) AS locked',
      [LOCK_CLASS_ID, LOCK_OBJECT_ID]
    );

    lockAcquired = lockResult.rows[0].locked;

    if (!lockAcquired) {
      console.log(
        '[alert reconciliation] Another reconciliation cycle is running. Skipping.'
      );

      return summary;
    }

    const orphanResult = await client.query(
      `SELECT t.threat_id
         FROM detected_threats t
        WHERE NOT EXISTS (
          SELECT 1
            FROM alerts a
           WHERE a.threat_id = t.threat_id
        )
        ORDER BY t.detected_at ASC
        LIMIT $1`,
      [MAX_BATCH_SIZE]
    );

    const orphanThreats = orphanResult.rows;

    if (orphanThreats.length === 0) {
      console.log(
        '[alert reconciliation] No orphan threats found.'
      );

      return summary;
    }

    console.log(
      `[alert reconciliation] Found ${orphanThreats.length} orphan threat(s).`
    );

    for (const threat of orphanThreats) {
      summary.processed++;

      try {
        await scoreThreat(threat.threat_id);

        summary.recovered++;

        console.log(
          `[alert reconciliation] Recovered threat: ${threat.threat_id}`
        );
      } catch (error) {
        summary.failed++;

        console.error(
          `[alert reconciliation] Failed to recover threat ${threat.threat_id}:`,
          error.message
        );
      }
    }

    console.log(
      `[alert reconciliation] Completed. Processed: ${summary.processed}, Recovered: ${summary.recovered}, Failed: ${summary.failed}`
    );

    return summary;
  } catch (error) {
    console.error(
      '[alert reconciliation] Reconciliation cycle failed:',
      error.message
    );

    throw error;
    } finally {
    let unlockFailed = false;

    if (lockAcquired) {
      try {
        await client.query(
          'SELECT pg_advisory_unlock($1, $2)',
          [LOCK_CLASS_ID, LOCK_OBJECT_ID]
        );
      } catch (unlockError) {
        unlockFailed = true;

        console.error(
          '[alert reconciliation] Failed to release advisory lock; discarding connection:',
          unlockError.message
        );
      }
    }

    client.release(unlockFailed);
  }
        
}

function startAlertReconciliation() {
  console.log(
    '[alert reconciliation] Starting reconciliation service.'
  );

  // Initial recovery when the backend starts.
  reconcileOrphanAlerts().catch((error) => {
    console.error(
      '[alert reconciliation] Initial recovery failed:',
      error.message
    );
  });

  // Periodic recovery every 60 seconds.
  const interval = setInterval(() => {
    reconcileOrphanAlerts().catch((error) => {
      console.error(
        '[alert reconciliation] Scheduled recovery failed:',
        error.message
      );
    });
  }, RECONCILIATION_INTERVAL_MS);

  return interval;
}

module.exports = {
  reconcileOrphanAlerts,
  startAlertReconciliation
};
