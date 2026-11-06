const { findAccount, verifyPassword, setPassword, listAccounts } = require('../data/accounts');
const { sendEvent } = require('../services/eventService');

// Default device id used when the tester doesn't override it - simulates
// "this is the browser/device normally used for this session."
const DEFAULT_DEVICE_ID = 'device-default-browser';

function resolveSourceIp(req, override) {
  if (override && override.trim() !== '') return override.trim();
  // req.ip respects Express's trust proxy setting; falls back to the raw
  // socket address for direct connections (e.g. inside the Ubuntu VM).
  return req.ip || req.socket.remoteAddress || '0.0.0.0';
}

function resolveDeviceId(override) {
  if (override && override.trim() !== '') return override.trim();
  return DEFAULT_DEVICE_ID;
}

/**
 * POST /api/auth/login
 * Body: { username, password, source_ip?, device_id? }
 *
 * source_ip and device_id are OPTIONAL overrides for generating controlled
 * test scenarios (e.g. repeating the same source IP across many requests to
 * simulate Brute Force / Password Spraying). Left blank, they default to the
 * real request IP and a fixed default device id - normal, realistic usage.
 */
async function login(req, res) {
  const { username, password, source_ip, device_id } = req.body;

  if (!username || typeof username !== 'string') {
    return res.status(400).json({ error: 'username is required' });
  }
  if (!password || typeof password !== 'string') {
    return res.status(400).json({ error: 'password is required' });
  }

  const account = findAccount(username);
const passwordValid = account ? verifyPassword(username, password) : false;
const loginStatus = passwordValid ? 'success' : 'failed';

const requestedAccessType = req.body.access_type;

if (
  passwordValid &&
  requestedAccessType &&
  (
    (requestedAccessType === 'privileged' && account.role !== 'privileged') ||
    (requestedAccessType === 'standard' && account.role === 'privileged')
  )
) {
  return res.status(403).json({
    error: 'access_type_mismatch',
    message: 'This account does not match the selected access type.'
  });
}

  const eventFields = {
    event_type: 'login',
    login_status: loginStatus,
    username,
    // If the account doesn't exist, we still report a role of 'standard' so
    // the event is well-formed - an unknown username is itself a signal the
    // detection engine can see via repeated failures, independent of role.
    user_role: account ? account.role : 'standard',
    source_ip: resolveSourceIp(req, source_ip),
    device_id: resolveDeviceId(device_id)
  };

  const deliveryResult = await sendEvent(eventFields);

  return res.status(passwordValid ? 200 : 401).json({
    login_status: loginStatus,
    username,
    event_delivered: deliveryResult.delivered,
    ...(deliveryResult.error ? { event_delivery_error: deliveryResult.error } : {})
  });
}

/**
 * POST /api/auth/password-reset
 * Body: { username, source_ip?, device_id? }
 *
 * Simulates a password reset request. Does not require the old password -
 * this is a controlled simulation, not a real recovery flow - but does
 * require the username to exist, and assigns a new simulated password so
 * repeated resets remain meaningful.
 */
async function passwordReset(req, res) {
  const { username, source_ip, device_id } = req.body;

  if (!username || typeof username !== 'string') {
    return res.status(400).json({ error: 'username is required' });
  }

  const account = findAccount(username);
  if (!account) {
    return res.status(404).json({ error: 'unknown username' });
  }

  // Assign a new simulated password so the account stays usable afterwards.
  const newPassword = `Reset#${Date.now().toString().slice(-6)}`;
  setPassword(username, newPassword);

  const eventFields = {
    event_type: 'password_reset',
    login_status: null,
    username,
    user_role: account.role,
    source_ip: resolveSourceIp(req, source_ip),
    device_id: resolveDeviceId(device_id)
  };

  const deliveryResult = await sendEvent(eventFields);

  return res.status(200).json({
    username,
    password_reset: true,
    event_delivered: deliveryResult.delivered,
    ...(deliveryResult.error ? { event_delivery_error: deliveryResult.error } : {})
  });
}

/**
 * GET /api/auth/accounts
 * Lists simulated accounts (username + role only) so the frontend can
 * populate a dropdown for testers. Never exposes passwords or hashes.
 */
function getAccounts(req, res) {
  res.json(listAccounts());
}

module.exports = { login, passwordReset, getAccounts };
