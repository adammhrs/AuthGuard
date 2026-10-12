// Simulated account directory for the Monitored Environment.
//
// These are NOT real credentials for any real system - this is a controlled,
// isolated simulation used only to generate authentication events for the
// monitoring platform to analyse. Passwords are intentionally simple and are
// hashed with bcrypt before being stored in memory (no plaintext storage,
// per project security requirements).
//
// Accounts include both standard and privileged roles so the event
// generator can produce events for all four detection profiles, including
// Suspicious Privileged Login.

const bcrypt = require('bcrypt');

const SALT_ROUNDS = 10;

// Plaintext passwords exist only here, at startup, for hashing into the
// in-memory account store below. They are never logged or transmitted.
const RAW_ACCOUNTS = [
  { username: 'admin', password: 'Admin#2024', role: 'privileged' },
  { username: 'itmanager', password: 'ItMgr#2024', role: 'privileged' },
  { username: 'alice', password: 'Alice#123', role: 'standard' },
  { username: 'bob', password: 'Bob#12345', role: 'standard' },
  { username: 'charlie', password: 'Charlie#99', role: 'standard' },
  { username: 'david', password: 'David#2024', role: 'standard' },
  { username: 'eve', password: 'Eve#54321', role: 'standard' }
];

// username -> { username, passwordHash, role }
const accounts = new Map();

function initAccounts() {
  for (const acc of RAW_ACCOUNTS) {
    accounts.set(acc.username, {
      username: acc.username,
      passwordHash: bcrypt.hashSync(acc.password, SALT_ROUNDS),
      role: acc.role
    });
  }
}

initAccounts();

function findAccount(username) {
  return accounts.get(username) || null;
}

function verifyPassword(username, password) {
  const account = findAccount(username);
  if (!account) return false;
  return bcrypt.compareSync(password, account.passwordHash);
}

function setPassword(username, newPassword) {
  const account = findAccount(username);
  if (!account) return false;
  account.passwordHash = bcrypt.hashSync(newPassword, SALT_ROUNDS);
  return true;
}

function listAccounts() {
  // Exposed to the frontend dropdown - role is useful for the tester to see
  // which accounts are privileged, but never expose password hashes.
  return Array.from(accounts.values()).map((a) => ({
    username: a.username,
    role: a.role
  }));
}

module.exports = {
  findAccount,
  verifyPassword,
  setPassword,
  listAccounts
};
