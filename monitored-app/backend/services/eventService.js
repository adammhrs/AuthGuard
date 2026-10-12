// Builds authentication event payloads and transmits them to the
// Monitoring Platform via REST API, per the approved architecture:
//
//   Simulated Authentication Web Application -> REST API -> Monitoring Platform
//
// The event schema matches the project specification's conceptual event
// structure. Contextual flags (is_off_hours, is_known_device) are NOT
// computed here - they are evaluated by the Monitoring Platform at
// ingestion time (Phase 4), since "known device" in particular requires
// server-side history the monitored app does not have.

const axios = require('axios');

const MONITORING_API_URL = process.env.MONITORING_PLATFORM_API_URL;
const MONITORING_API_KEY = process.env.MONITORING_PLATFORM_API_KEY;

/**
 * Sends one authentication event to the Monitoring Platform.
 *
 * @param {Object} fields
 * @param {'login'|'password_reset'} fields.event_type
 * @param {'success'|'failed'|null} fields.login_status - required for 'login', null for 'password_reset'
 * @param {string} fields.username
 * @param {'standard'|'privileged'} fields.user_role
 * @param {string} fields.source_ip
 * @param {string} fields.device_id
 * @returns {Promise<{ delivered: boolean, error?: string }>}
 */
async function sendEvent(fields) {
  const event = {
    timestamp: new Date().toISOString(),
    event_type: fields.event_type,
    login_status: fields.login_status ?? null,
    username: fields.username,
    user_role: fields.user_role,
    source_ip: fields.source_ip,
    device_id: fields.device_id
  };

  if (!MONITORING_API_URL) {
    console.warn('[eventService] MONITORING_PLATFORM_API_URL not configured - event not sent:', event);
    return { delivered: false, error: 'MONITORING_PLATFORM_API_URL not configured' };
  }

  try {
    await axios.post(MONITORING_API_URL, event, {
      headers: {
        'Content-Type': 'application/json',
        'X-API-Key': MONITORING_API_KEY || ''
      },
      timeout: 3000
    });
    return { delivered: true };
  } catch (err) {
    // The monitored app must keep functioning even if the Monitoring
    // Platform is temporarily unreachable (e.g. not started yet, or on a
    // different machine during development) - we log and move on rather
    // than failing the user's login attempt.
    const reason = err.response
      ? `Monitoring Platform responded ${err.response.status}`
      : err.message;
    console.warn(`[eventService] Failed to deliver event (${fields.event_type}/${fields.username}): ${reason}`);
    return { delivered: false, error: reason };
  }
}

module.exports = { sendEvent };
