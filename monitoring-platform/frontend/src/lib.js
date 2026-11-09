// Shared constants and formatting helpers for the AuthGuard dashboard.

export const API_BASE =
  import.meta.env.VITE_API_BASE_URL || 'http://localhost:5000/api';

// How often the dashboard re-reads data while the tab is visible.
export const REFRESH_INTERVAL_MS = 30000;

export const DISPLAY_TIME_ZONE = 'Asia/Kuala_Lumpur';

export const PAGES = [
  { id: 'overview', label: 'Overview', icon: 'overview' },
  { id: 'alerts', label: 'Alerts', icon: 'alerts' },
  { id: 'events', label: 'Authentication events', icon: 'events' },
  { id: 'rules', label: 'Detection rules', icon: 'rules' },
  { id: 'scoring', label: 'Risk scoring', icon: 'scoring' },
];

export const RANGES = [
  { key: '24h', label: '24 hours', sentence: 'the last 24 hours' },
  { key: '7d', label: '7 days', sentence: 'the last 7 days' },
  { key: '30d', label: '30 days', sentence: 'the last 30 days' },
  { key: 'all', label: 'All time', sentence: 'all recorded activity' },
];

// Risk levels, highest first. Colour comes from CSS (--risk-*), so the
// palette is defined in one place for both themes.
export const RISK_LEVELS = [
  { key: 'critical', label: 'Critical', min: 75 },
  { key: 'high', label: 'High', min: 50 },
  { key: 'medium', label: 'Medium', min: 25 },
  { key: 'low', label: 'Low', min: 0 },
];

// The four detection rules, as implemented in the backend. Base scores match
// BASE_SCORES in services/riskScoring; the starting level follows from them.
export const RULES = [
  {
    code: 'failed_login_burst',
    name: 'Failed Login Burst',
    condition: 'At least 3 failed logins for one username, from any IP',
    window: '5 minutes',
    baseScore: 20,
    mitre: null,
    note: 'Early warning. Escalates only when context adds risk.',
    excludedModifiers: [],
  },
  {
    code: 'brute_force',
    name: 'Brute Force',
    condition: 'At least 5 failed logins for one username from the same IP',
    window: '5 minutes',
    baseScore: 70,
    mitre: { id: 'T1110', name: 'Brute Force' },
    note: 'Any applicable modifier makes it Critical.',
    excludedModifiers: [],
  },
  {
    code: 'password_spraying',
    name: 'Password Spraying',
    condition: 'Failed logins for at least 5 different usernames from the same IP',
    window: '5 minutes',
    baseScore: 70,
    mitre: { id: 'T1110.003', name: 'Password Spraying' },
    note: 'Counts across accounts, because spraying keeps attempts per account low.',
    excludedModifiers: [],
  },
  {
    code: 'suspicious_privileged_login',
    name: 'Suspicious Privileged Login',
    condition: 'A successful privileged login from a device not seen before for that account',
    window: 'Each login',
    baseScore: 75,
    mitre: { id: 'T1078', name: 'Valid Accounts' },
    note: 'Always at least Critical. Privileged account and unknown device are part of the rule, so they are not added again.',
    excludedModifiers: ['privileged_account', 'unknown_device'],
  },
];

export const RULES_BY_CODE = Object.fromEntries(RULES.map((r) => [r.code, r]));

export const MODIFIER_INFO = {
  privileged_account: {
    title: 'Privileged account',
    trigger: 'An event in the threat belongs to a privileged account.',
    why: 'A compromised administrator account has the greatest impact.',
    applied: true,
  },
  multiple_source_ips: {
    title: 'Multiple source IPs',
    trigger: 'The threat involves more than one source IP address.',
    why: 'Spreading attempts across addresses suggests automation or evasion.',
    applied: true,
  },
  off_hours_login: {
    title: 'Off-hours activity',
    trigger: 'An event falls outside Monday to Friday, 09:00 until before 17:00 Malaysia time.',
    why: 'Activity outside working hours is less likely to be routine.',
    applied: true,
  },
  unknown_device: {
    title: 'Unknown device',
    trigger: 'An event comes from a device with no earlier successful login for that account.',
    why: 'A new device for an account is a common sign of credential misuse.',
    applied: true,
  },
  password_reset_after_failures: {
    title: 'Password reset after failures',
    trigger: 'A password reset follows repeated failed logins.',
    why: 'Defined for future use. It is stored in the database but not applied by the current scoring.',
    applied: false,
  },
};

export function riskLevelFor(score) {
  const n = Number(score) || 0;
  return RISK_LEVELS.find((level) => n >= level.min) ?? RISK_LEVELS[3];
}

export function ruleName(code) {
  return RULES_BY_CODE[code]?.name ?? String(code || '').replaceAll('_', ' ');
}

export function alertRef(alert) {
  return `ALT-${String(alert.alert_number ?? '').padStart(4, '0')}`;
}

const dateTimeFormat = new Intl.DateTimeFormat('en-GB', {
  timeZone: DISPLAY_TIME_ZONE,
  day: 'numeric',
  month: 'short',
  year: 'numeric',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
});

const timeFormat = new Intl.DateTimeFormat('en-GB', {
  timeZone: DISPLAY_TIME_ZONE,
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
});

export function formatDateTime(value) {
  if (!value) return '—';
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? '—' : dateTimeFormat.format(date);
}

export function formatTime(value) {
  if (!value) return '—';
  return timeFormat.format(new Date(value));
}

export function plural(count, one, many = `${one}s`) {
  return `${count} ${count === 1 ? one : many}`;
}

// Plain-language explanations shown by the "?" help buttons.
export const HELP = {
  failed_login_burst:
    'Three or more wrong passwords for one account within 5 minutes, from any IP address. An early warning, not proof of an attack.',
  brute_force:
    'Five or more wrong passwords for one account from the same IP address within 5 minutes. Someone may be guessing the password.',
  password_spraying:
    'Wrong passwords for five or more different accounts from the same IP address within 5 minutes. Someone may be trying one common password on many accounts.',
  suspicious_privileged_login:
    'An administrator account signed in successfully from a device it has not used before. Check with the account owner that it was them.',
  failedLogins:
    'Sign-in attempts with a wrong password or an unknown username. A few are normal; many in a short time can mean an attack.',
  alerts:
    'AuthGuard raises an alert when a detection rule matches. Each alert has a risk score from 0 to 100.',
  critical:
    'Alerts with a risk score of 75 or more. Review these first.',
  riskLevels:
    'Each alert gets a score: Low 0–24, Medium 25–49, High 50–74, Critical 75–100. The score is the rule\'s base score plus extra points for context such as an admin account or off-hours activity.',
  earlyWarning:
    'Failed Login Burst alerts are early warnings: they show unusual failures that may lead to an attack, not a confirmed attack.',
  scoring:
    'Every detected threat should get an alert with a score. If scoring fails, AuthGuard retries every 60 seconds. "Scoring OK" means nothing is waiting.',
};
