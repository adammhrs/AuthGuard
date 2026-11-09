const pool = require('../../config/db');

const BASE_SCORES = {
  failed_login_burst: 20,
  brute_force: 70,
  password_spraying: 70,
  suspicious_privileged_login: 75
};

function getRiskLevel(score) {
  if (score >= 75) return 'Critical';
  if (score >= 50) return 'High';
  if (score >= 25) return 'Medium';
  return 'Low';
}

function getExplanation(threat, modifiers, finalScore) {
  const descriptions = {
    failed_login_burst: 'A burst of failed login attempts was detected.',
    brute_force: 'Repeated failed login attempts from the same source were detected.',
    password_spraying: 'Failed login attempts across multiple accounts were detected.',
    suspicious_privileged_login: 'A privileged account logged in from an unfamiliar device.'
  };

  const applied = modifiers.map((modifier) => modifier.description);

  let explanation = descriptions[threat.threat_type] ||
    'A suspicious authentication pattern was detected.';

  if (applied.length > 0) {
    explanation += ` Risk factors: ${applied.join('; ')}.`;
  }

  explanation += ` Final risk score: ${finalScore}/100.`;

  return explanation;
}

function getRecommendedAction(threat, riskLevel) {
  if (threat.threat_type === 'suspicious_privileged_login') {
    return 'Verify the privileged login with the account owner and review the associated device and activity.';
  }

  if (threat.threat_type === 'password_spraying') {
    return 'Review the source IP and affected accounts, and investigate whether the attempts indicate credential abuse.';
  }

  if (threat.threat_type === 'brute_force') {
    return 'Investigate the source IP, review the targeted account, and consider protective measures if the activity is confirmed malicious.';
  }

  if (riskLevel === 'Low') {
    return 'Monitor for additional failed login attempts and investigate if the pattern continues.';
  }

  return 'Review the affected account and source IP, and monitor for repeated authentication failures.';
}

async function scoreThreat(threatId) {
  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const threatResult = await client.query(
      `SELECT threat_id, threat_type, primary_username, source_ip,
              event_count, detection_window_start, detection_window_end
         FROM detected_threats
        WHERE threat_id = $1
        FOR UPDATE`,
      [threatId]
    );

    if (threatResult.rows.length === 0) {
      throw new Error(`Threat not found: ${threatId}`);
    }

    const threat = threatResult.rows[0];
    const baseScore = BASE_SCORES[threat.threat_type];

    if (baseScore === undefined) {
      throw new Error(`No base score configured for threat type: ${threat.threat_type}`);
    }

    const eventResult = await client.query(
      `SELECT ae.user_role, ae.is_known_device, ae.is_off_hours,
              ae.event_type, ae.login_status, ae.username, ae.source_ip
         FROM threat_events te
         JOIN authentication_events ae ON ae.event_id = te.event_id
        WHERE te.threat_id = $1`,
      [threatId]
    );

    const events = eventResult.rows;
const modifierCodes = new Set();

const intrinsicModifierExclusions = {
  suspicious_privileged_login: new Set([
    'privileged_account',
    'unknown_device'
  ])
};

const excludedModifiers =
  intrinsicModifierExclusions[threat.threat_type] || new Set();

if (
  events.some((event) => event.user_role === 'privileged') &&
  !excludedModifiers.has('privileged_account')
) {
  modifierCodes.add('privileged_account');
}

if (
  events.some((event) => event.is_known_device === false) &&
  !excludedModifiers.has('unknown_device')
) {
  modifierCodes.add('unknown_device');
}

if (events.some((event) => event.is_off_hours === true)) {
  modifierCodes.add('off_hours_login');
}
    const distinctSourceIps = new Set(
      events
        .map((event) => event.source_ip)
        .filter(Boolean)
    );

    if (distinctSourceIps.size > 1) {
      modifierCodes.add('multiple_source_ips');
    }

    const modifiersResult = await client.query(
      `SELECT modifier_code, description, weight
         FROM risk_modifiers
        WHERE modifier_code = ANY($1::varchar[])
        ORDER BY modifier_code`,
      [Array.from(modifierCodes)]
    );

    const modifiers = modifiersResult.rows;
    const modifierTotal = modifiers.reduce(
      (total, modifier) => total + modifier.weight,
      0
    );

    const finalScore = Math.min(100, baseScore + modifierTotal);
    const riskLevel = getRiskLevel(finalScore);
    const isEarlyWarning = threat.threat_type === 'failed_login_burst';

   
const mitreMapping = {
  brute_force: {
    id: 'T1110',
    name: 'Brute Force'
  },
  password_spraying: {
    id: 'T1110.003',
    name: 'Password Spraying'
  },
  suspicious_privileged_login: {
    id: 'T1078',
    name: 'Valid Accounts'
  }
};


const mitreTechnique = mitreMapping[threat.threat_type] || null;

    const explanation = getExplanation(threat, modifiers, finalScore);
    const recommendedAction = getRecommendedAction(threat, riskLevel);

    const alertResult = await client.query(
  `INSERT INTO alerts (
     threat_id, base_score, modifier_total, final_score,
     risk_level, is_early_warning, explanation, recommended_action,
     mitre_technique_id, mitre_technique_name
   )
   VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)
   ON CONFLICT (threat_id)
   DO UPDATE SET
     base_score = EXCLUDED.base_score,
     modifier_total = EXCLUDED.modifier_total,
     final_score = EXCLUDED.final_score,
     risk_level = EXCLUDED.risk_level,
     is_early_warning = EXCLUDED.is_early_warning,
     explanation = EXCLUDED.explanation,
     recommended_action = EXCLUDED.recommended_action,
     mitre_technique_id = EXCLUDED.mitre_technique_id,
     mitre_technique_name = EXCLUDED.mitre_technique_name,
     -- A resolved alert goes back to open when more events have joined its
     -- threat since it was resolved (the activity is continuing).
     status = CASE
       WHEN alerts.status = 'resolved'
        AND $11::int > COALESCE(alerts.resolved_event_count, 0)
       THEN 'open'
       ELSE alerts.status
     END,
     reopened_at = CASE
       WHEN alerts.status = 'resolved'
        AND $11::int > COALESCE(alerts.resolved_event_count, 0)
       THEN now()
       ELSE alerts.reopened_at
     END
   RETURNING alert_id, threat_id, base_score, modifier_total,
             final_score, risk_level, is_early_warning,
             explanation, recommended_action,
             mitre_technique_id, mitre_technique_name, created_at`,
  [
    threatId,
    baseScore,
    modifierTotal,
    finalScore,
    riskLevel,
    isEarlyWarning,
    explanation,
    recommendedAction,
    mitreTechnique?.id ?? null,
    mitreTechnique?.name ?? null,
    threat.event_count
  ]
);

    const alert = alertResult.rows[0];

    await client.query(
      'DELETE FROM alert_modifiers WHERE alert_id = $1',
      [alert.alert_id]
    );

    for (const modifier of modifiers) {
      await client.query(
        `INSERT INTO alert_modifiers (alert_id, modifier_code)
         VALUES ($1, $2)
         ON CONFLICT DO NOTHING`,
        [alert.alert_id, modifier.modifier_code]
      );
    }

    await client.query('COMMIT');

    return {
      ...alert,
      modifiers: modifiers.map((modifier) => ({
        code: modifier.modifier_code,
        description: modifier.description,
        weight: modifier.weight
      }))
    };
  } catch (error) {
    await client.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    client.release();
  }
}

module.exports = { scoreThreat };