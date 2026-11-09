// Simulated Authentication Web Application - frontend logic.
//
// Talks only to this app's own backend (monitored-app/backend), which in
// turn forwards authentication events to the Monitoring Platform. This
// frontend never talks to the Monitoring Platform directly.

const API_BASE = '/api/auth';

// Per-browser device identifier. Created once with a random value and kept
// in this browser's localStorage, so each laptop/browser is a separate
// "device" for AuthGuard's known-device check. If storage is unavailable
// (e.g. a private window), a random ID is used for this page load only.
const DEVICE_ID_KEY = 'authguard-demo-device-id';

function randomId() {
  if (window.crypto && typeof window.crypto.randomUUID === 'function') {
    return window.crypto.randomUUID();
  }
  return Date.now().toString(36) + Math.random().toString(36).slice(2, 10);
}

let pageDeviceId = null;

function getBrowserDeviceId() {
  try {
    let id = localStorage.getItem(DEVICE_ID_KEY);
    if (!id) {
      id = `browser-${randomId()}`;
      localStorage.setItem(DEVICE_ID_KEY, id);
    }
    return id;
  } catch {
    if (!pageDeviceId) pageDeviceId = `browser-${randomId()}`;
    return pageDeviceId;
  }
}

// Show or hide the login password
const loginPassword = document.getElementById('login-password');
const passwordToggle = document.getElementById('toggle-login-password');


passwordToggle.addEventListener('click', () => {
  const shouldShow = loginPassword.type === 'password';
  loginPassword.type = shouldShow ? 'text' : 'password';

  const eyeIcon = document.getElementById('password-eye-icon');

  eyeIcon.innerHTML = shouldShow
    ? '<path d="M3 3l18 18"/><path d="M10.6 10.6a2 2 0 0 0 2.8 2.8"/><path d="M9.9 5.2A10.8 10.8 0 0 1 12 5c6.5 0 10 7 10 7a15.7 15.7 0 0 1-3.1 3.8"/><path d="M6.6 6.6C3.6 8.5 2 12 2 12s3.5 7 10 7a10.8 10.8 0 0 0 4-.8"/>'
    : '<path d="M2 12s3.5-7 10-7 10 7 10 7-3.5 7-10 7-10-7-10-7Z"/><circle cx="12" cy="12" r="3"/>';

  passwordToggle.setAttribute(
    'aria-label',
    shouldShow ? 'Hide password' : 'Show password'
  );
  passwordToggle.setAttribute(
    'title',
    shouldShow ? 'Hide password' : 'Show password'
  );
  passwordToggle.setAttribute('aria-pressed', String(shouldShow));
});



const loginPanel = document.getElementById('login-panel');
const resetPanel = document.getElementById('reset-panel');

const standardAccessButton = document.getElementById('standard-access');
const privilegedAccessButton = document.getElementById('privileged-access');
const loginDescription = document.getElementById('login-description');

// Selected account type, sent with each sign-in. The backend refuses a
// correct password if the account does not match the selected type.
let currentAccessType = 'standard';

function setAccessType(accessType) {
  currentAccessType = accessType;
  const isPrivileged = accessType === 'privileged';

  standardAccessButton.setAttribute('aria-pressed', String(!isPrivileged));
  privilegedAccessButton.setAttribute('aria-pressed', String(isPrivileged));

  loginDescription.textContent = isPrivileged
    ? 'Administrators and IT managers, such as admin or itmanager.'
    : 'Standard staff accounts, such as alice or bob.';

  document.getElementById('login-password').value = '';
  const result = document.getElementById('login-result');
  result.textContent = '';
  result.classList.remove('success', 'error');
}

standardAccessButton.addEventListener('click', () => setAccessType('standard'));
privilegedAccessButton.addEventListener('click', () => setAccessType('privileged'));

// Switch the left side of the card between signing in and password reset.
const panelSwitch = document.getElementById('panel-switch');
const sideTitle = document.getElementById('side-title');
const sideText = document.getElementById('side-text');

function showReset() {
  document.getElementById('reset-username').value =
    document.getElementById('login-username').value.trim();
  const result = document.getElementById('reset-result');
  result.textContent = '';
  result.classList.remove('success', 'error');

  loginPanel.hidden = true;
  resetPanel.hidden = false;
  sideTitle.textContent = 'Locked out?';
  sideText.textContent =
    'Password resets are recorded by AuthGuard as events too. In this demo the account gets a new random password until the app restarts.';
  panelSwitch.textContent = 'Back to sign in';
  document.title = 'Reset password | Test Portal';
}

function showLogin() {
  resetPanel.hidden = true;
  loginPanel.hidden = false;
  sideTitle.textContent = 'Welcome back';
  sideText.textContent =
    'Every sign-in on this portal is sent to AuthGuard. Get the password wrong three times and watch the dashboard raise an early warning.';
  panelSwitch.textContent = 'Reset a password';
  document.title = 'Sign in | Test Portal';
}

document.getElementById('show-reset').addEventListener('click', showReset);
document.getElementById('back-to-login').addEventListener('click', showLogin);
panelSwitch.addEventListener('click', () => {
  if (resetPanel.hidden) showReset();
  else showLogin();
});

// "Open testing tools" on the right panel opens the tools section.
document.querySelector('.art-link').addEventListener('click', () => {
  document.getElementById('testing-tools').open = true;
});

// NOTE: these demo passwords mirror monitored-app/backend/data/accounts.js.
// They are not real secrets - this is a controlled simulation used only to
// generate test traffic - but they exist ONLY here in the frontend to let
// the Scenario Runner demonstrate a genuine "successful login" case (e.g.
// Suspicious Privileged Login requires an actually-successful privileged
// login). If accounts.js passwords change, update this map to match.
const DEMO_PASSWORDS = {
  admin: 'Admin#2024',
  itmanager: 'ItMgr#2024',
  alice: 'Alice#123',
  bob: 'Bob#12345',
  charlie: 'Charlie#99',
  david: 'David#2024',
  eve: 'Eve#54321'
};

const WRONG_PASSWORD = 'WrongPassword123';
const COMMON_SPRAY_PASSWORD = 'Summer2024!';
const UNFAMILIAR_IP = '203.0.113.77';

function showResult(el, data, isError) {
  el.replaceChildren();
  el.classList.remove('success', 'error');
  el.classList.add(isError ? 'error' : 'success');

  const heading = document.createElement('strong');
  heading.textContent = isError ? 'Request unsuccessful' : 'Request successful';

  const message = document.createElement('p');
  message.textContent =
    typeof data === 'string'
      ? data
      : data.message || data.error || 'Request completed.';

  el.append(heading, message);
}

async function postJson(path, body) {
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify(body)
  });
  let data;
  try {
    data = await res.json();
  } catch {
    data = { error: 'Invalid response from server' };
  }
  return { ok: res.ok, status: res.status, data };
}

async function loadAccounts() {
  try {
    const res = await fetch(`${API_BASE}/accounts`);
    const accounts = await res.json();

    const datalist = document.getElementById('account-list');
    const tbody = document.querySelector('#accounts-table tbody');
    datalist.innerHTML = '';
    tbody.innerHTML = '';

    accounts.forEach((acc) => {
      const option = document.createElement('option');
      option.value = acc.username;
      datalist.appendChild(option);

      const row = document.createElement('tr');
      row.innerHTML = `<td>${acc.username}</td><td>${acc.role}</td>`;
      tbody.appendChild(row);
    });
  } catch (err) {
    console.warn('Failed to load accounts list:', err);
  }
}

// --- Login form ---
document.getElementById('login-form').addEventListener('submit', async (e) => {
  e.preventDefault();

  const form = e.currentTarget;
  const button = form.querySelector('button[type="submit"]');
  const resultEl = document.getElementById('login-result');

  const username = document.getElementById('login-username').value.trim();
  const password = loginPassword.value;
  const source_ip = document.getElementById('login-ip').value.trim();
  const device_id =
    document.getElementById('login-device').value.trim() || getBrowserDeviceId();

  button.disabled = true;
  button.textContent = 'Signing in...';
  resultEl.textContent = '';
  resultEl.classList.remove('success', 'error');

  try {
    const { ok, data } = await postJson('/login', {
  username,
  password,
  source_ip,
  device_id,
  access_type: currentAccessType
});

    if (ok && data.login_status === 'success') {
      showResult(resultEl, {
        message: `Welcome, ${data.username || username}. You have signed in successfully.`
      }, false);
    
      } else if (data?.error === 'access_type_mismatch') {
        showResult(resultEl, {
          message: 'This account does not match the selected account type. Switch between Standard and Privileged above, then try again.'
        }, true);
      } else {
        showResult(resultEl, {
          message: 'The username or password is incorrect. Please try again.'
        }, true);
      }

  } catch (err) {
    showResult(resultEl, {
      message: 'Unable to contact the authentication service. Please try again.'
    }, true);
  } finally {
    button.disabled = false;
    button.textContent = 'Sign in';
  }
});

// --- Password reset form ---
document.getElementById('reset-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const username = document.getElementById('reset-username').value.trim();
  const source_ip = document.getElementById('reset-ip').value.trim();
  const device_id =
    document.getElementById('reset-device').value.trim() || getBrowserDeviceId();

  const { ok, data } = await postJson('/password-reset', { username, source_ip, device_id });
  showResult(document.getElementById('reset-result'), data, !ok);
});

// --- Scenario runner ---
// Fires a controlled sequence of login attempts matching one of the four
// approved detection profiles, so the detection engine (Phase 5) and risk
// engine (Phase 6) have realistic, repeatable traffic to test against.

async function fireLogin(username, password, source_ip, device_id) {
  return postJson('/login', { username, password, source_ip, device_id });
}

async function runScenario(type, targetUsername, sourceIp) {
  const log = [];

  switch (type) {
    case 'normal': {
      const pwd = DEMO_PASSWORDS[targetUsername] || WRONG_PASSWORD;
      const r = await fireLogin(targetUsername, pwd, sourceIp, 'device-default-browser');
      log.push(`Login (${targetUsername}): ${r.data.login_status || r.data.error}`);
      break;
    }

    case 'failed_login_burst': {
      // 3 failed logins, same username, same IP, within 5 minutes
      for (let i = 1; i <= 3; i++) {
        const r = await fireLogin(targetUsername, WRONG_PASSWORD, sourceIp, 'device-default-browser');
        log.push(`Attempt ${i}: ${r.data.login_status}`);
      }
      break;
    }

    case 'brute_force': {
      // 5 failed logins, same IP + same username, within 5 minutes
      for (let i = 1; i <= 5; i++) {
        const r = await fireLogin(targetUsername, WRONG_PASSWORD, sourceIp, 'device-default-browser');
        log.push(`Attempt ${i}: ${r.data.login_status}`);
      }
      break;
    }

    case 'password_spraying': {
      // 5 different usernames, same IP, common password attempt, within 10 min
      const usernames = ['alice', 'bob', 'charlie', 'david', 'eve'];
      for (const uname of usernames) {
        const r = await fireLogin(uname, COMMON_SPRAY_PASSWORD, sourceIp, 'device-spray');
        log.push(`${uname}: ${r.data.login_status}`);
      }
      break;
    }

    
case 'suspicious_privileged_login': {
  const pwd = DEMO_PASSWORDS.admin;

  const testDeviceId = `device-unrecognised-${Date.now()}`;

const r = await fireLogin(
  'admin',
  pwd,
  UNFAMILIAR_IP,
  testDeviceId
);

  if (!r.ok || r.data.login_status !== 'success') {
    log.push('Authentication failed: admin login was unsuccessful.');
    break;
  }

  log.push('Authentication successful: admin logged in from an unfamiliar device.');
  log.push('AuthGuard is checking the event for suspicious activity.');

  break;
}


    default:
      log.push('Unknown scenario type');
  }

  return log;
}

document.getElementById('scenario-form').addEventListener('submit', async (e) => {
  e.preventDefault();
  const type = document.getElementById('scenario-type').value;
  const username = document.getElementById('scenario-username').value.trim() || 'alice';
  const ip = document.getElementById('scenario-ip').value.trim() || '192.168.1.50';

  const resultEl = document.getElementById('scenario-result');
  resultEl.textContent = 'Running scenario...';
  resultEl.classList.remove('success', 'error');

  try {
    const log = await runScenario(type, username, ip);
    showResult(resultEl, log.join('\n'), false);
  } catch (err) {
    showResult(resultEl, `Scenario failed: ${err.message}`, true);
  }
});


document.querySelectorAll('.privileged-account-button').forEach((button) => {
  button.addEventListener('click', () => {
    const usernameInput = document.getElementById('login-username');
    const passwordInput = document.getElementById('login-password');

    usernameInput.value = button.dataset.username;
    passwordInput.value = '';
    usernameInput.focus();
  });
});

loadAccounts();
