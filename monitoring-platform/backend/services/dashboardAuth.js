// Administrator login for the dashboard.
//
// One administrator account, configured through environment variables:
//   DASHBOARD_ADMIN_USERNAME       the login name
//   DASHBOARD_ADMIN_PASSWORD_HASH  output of scripts/hash-password.js
//                                  (scrypt; the plain password is never stored)
//   DASHBOARD_SESSION_SECRET       long random string used to sign session tokens
//   DASHBOARD_SESSION_HOURS        optional, default 8
//
// Session tokens are signed with HMAC-SHA256 and expire. They are not stored
// on the server, so signing out simply discards the token in the browser,
// and changing DASHBOARD_SESSION_SECRET signs everyone out.
//
// If any required variable is missing, login and every protected route answer
// 503, so the dashboard data is never served without a login ("fail closed").
// Uses only Node's built-in crypto module, so no new dependencies.

const crypto = require('node:crypto');

const SCRYPT_KEYLEN = 64;
const MAX_FAILURES = 5; // per client IP
const FAILURE_WINDOW_MS = 15 * 60 * 1000; // 15 minutes

function config() {
  const username = process.env.DASHBOARD_ADMIN_USERNAME;
  const passwordHash = process.env.DASHBOARD_ADMIN_PASSWORD_HASH;
  const secret = process.env.DASHBOARD_SESSION_SECRET;
  const hours = Number(process.env.DASHBOARD_SESSION_HOURS) || 8;

  if (!username || !passwordHash || !secret || secret.length < 32) {
    return null;
  }
  return { username, passwordHash, secret, ttlMs: hours * 60 * 60 * 1000 };
}

// ---------------------------------------------------------------------------
// Password hashing (scrypt). Format: scrypt:N:r:p:salt:hash (base64url).
// Colons, not dollar signs, so the value is safe in .env files and Docker
// Compose, which treat $ as the start of a variable.
// ---------------------------------------------------------------------------

function hashPassword(password) {
  const N = 16384;
  const r = 8;
  const p = 1;
  const salt = crypto.randomBytes(16);
  const hash = crypto.scryptSync(password, salt, SCRYPT_KEYLEN, { N, r, p });
  return ['scrypt', N, r, p, salt.toString('base64url'), hash.toString('base64url')].join(':');
}

function nonEmpty(value) {
  return typeof value === 'string' && value.length > 0;
}

function verifyPassword(password, stored) {
  const parts = String(stored).trim().split(':');
  if (parts.length !== 6 || parts[0] !== 'scrypt' || !nonEmpty(parts[5])) return false;

  const [, N, r, p, saltB64, hashB64] = parts;
  const expected = Buffer.from(hashB64, 'base64url');
  let actual;
  try {
    actual = crypto.scryptSync(password, Buffer.from(saltB64, 'base64url'), expected.length, {
      N: Number(N),
      r: Number(r),
      p: Number(p),
    });
  } catch {
    return false;
  }
  return actual.length === expected.length && crypto.timingSafeEqual(actual, expected);
}

function safeEqualText(a, b) {
  const ha = crypto.createHash('sha256').update(String(a)).digest();
  const hb = crypto.createHash('sha256').update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

// ---------------------------------------------------------------------------
// Session tokens: base64url(payload).base64url(hmac)
// ---------------------------------------------------------------------------

function sign(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload)).toString('base64url');
  const mac = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${mac}`;
}

function verifyToken(token, secret) {
  if (typeof token !== 'string' || !token.includes('.')) return null;
  const [body, mac] = token.split('.');
  const expected = crypto.createHmac('sha256', secret).update(body).digest();
  let given;
  try {
    given = Buffer.from(mac, 'base64url');
  } catch {
    return null;
  }
  if (given.length !== expected.length || !crypto.timingSafeEqual(given, expected)) {
    return null;
  }
  let payload;
  try {
    payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
  } catch {
    return null;
  }
  if (!payload || typeof payload.exp !== 'number' || payload.exp < Date.now()) {
    return null;
  }
  return payload;
}

// ---------------------------------------------------------------------------
// Failed-login limit per client IP (in memory)
// ---------------------------------------------------------------------------

const failures = new Map(); // ip -> { count, first }

function isLockedOut(ip) {
  const entry = failures.get(ip);
  if (!entry) return 0;
  const elapsed = Date.now() - entry.first;
  if (elapsed > FAILURE_WINDOW_MS) {
    failures.delete(ip);
    return 0;
  }
  return entry.count >= MAX_FAILURES ? Math.ceil((FAILURE_WINDOW_MS - elapsed) / 1000) : 0;
}

function recordFailure(ip) {
  const entry = failures.get(ip);
  if (!entry || Date.now() - entry.first > FAILURE_WINDOW_MS) {
    failures.set(ip, { count: 1, first: Date.now() });
  } else {
    entry.count += 1;
  }
}

// Keep the map small.
setInterval(() => {
  const now = Date.now();
  for (const [ip, entry] of failures) {
    if (now - entry.first > FAILURE_WINDOW_MS) failures.delete(ip);
  }
}, FAILURE_WINDOW_MS).unref();

// ---------------------------------------------------------------------------
// Express handlers
// ---------------------------------------------------------------------------

function notConfigured(res) {
  console.error(
    '[dashboard auth] DASHBOARD_ADMIN_USERNAME, DASHBOARD_ADMIN_PASSWORD_HASH or DASHBOARD_SESSION_SECRET (32+ characters) is not set.'
  );
  return res.status(503).json({ error: 'Dashboard login is not configured on the server' });
}

function login(req, res) {
  const cfg = config();
  if (!cfg) return notConfigured(res);

  const ip = req.ip || 'unknown';
  const wait = isLockedOut(ip);
  if (wait) {
    res.set('Retry-After', String(wait));
    return res.status(429).json({
      error: 'Too many failed sign-in attempts. Try again later.',
      retryAfterSeconds: wait,
    });
  }

  const { username, password } = req.body || {};
  if (typeof username !== 'string' || typeof password !== 'string' || password.length > 200) {
    return res.status(400).json({ error: 'Username and password are required' });
  }

  // Check both, always, so the response time does not reveal which was wrong.
  const userOk = safeEqualText(username.trim(), cfg.username);
  const passOk = verifyPassword(password, cfg.passwordHash);

  if (!userOk || !passOk) {
    recordFailure(ip);
    console.warn(`[dashboard auth] Failed sign-in from ${ip}`);
    return res.status(401).json({ error: 'Incorrect username or password' });
  }

  failures.delete(ip);
  const expiresAt = Date.now() + cfg.ttlMs;
  const token = sign({ sub: cfg.username, exp: expiresAt }, cfg.secret);
  console.log(`[dashboard auth] Signed in from ${ip}`);
  return res.json({ token, username: cfg.username, expiresAt: new Date(expiresAt).toISOString() });
}

function requireDashboardAuth(req, res, next) {
  const cfg = config();
  if (!cfg) return notConfigured(res);

  const header = req.get('Authorization') || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const payload = verifyToken(token, cfg.secret);
  if (!payload || payload.sub !== cfg.username) {
    return res.status(401).json({ error: 'Sign in to view the dashboard' });
  }
  req.dashboardUser = payload.sub;
  return next();
}

function me(req, res) {
  return res.json({ username: req.dashboardUser });
}

module.exports = { hashPassword, verifyPassword, login, requireDashboardAuth, me };
