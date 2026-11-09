import { useCallback, useEffect, useRef, useState } from 'react';
import './App.css';
import { api, clearSession, loadSession, setOnExpired, signIn } from './auth.js';
import { AlertDialog, Icon } from './components.jsx';
import { HELP, PAGES, RANGES, REFRESH_INTERVAL_MS, formatTime } from './lib.js';
import { AlertsPage, EventsPage, OverviewPage, RulesPage, ScoringPage } from './pages.jsx';

function readStored(key, fallback) {
  try {
    return localStorage.getItem(key) ?? fallback;
  } catch {
    return fallback;
  }
}

function writeStored(key, value) {
  try {
    localStorage.setItem(key, value);
  } catch {
    /* storage unavailable; the setting lasts for this visit only */
  }
}

function pageFromHash() {
  const id = window.location.hash.replace('#', '');
  return PAGES.some((p) => p.id === id) ? id : 'overview';
}

function Dashboard({ user, onSignOut }) {
  const [page, setPage] = useState(pageFromHash);
  const [theme, setTheme] = useState(() => readStored('authguard-theme', 'light'));
  const [range, setRange] = useState(() => {
    const stored = readStored('authguard-range', '7d');
    return RANGES.some((r) => r.key === stored) ? stored : '7d';
  });

  const [summary, setSummary] = useState(null);
  const [summaryError, setSummaryError] = useState('');
  const [alerts, setAlerts] = useState([]);
  const [alertsError, setAlertsError] = useState('');
  const [events, setEvents] = useState([]);
  const [eventsError, setEventsError] = useState('');
  const [modifiers, setModifiers] = useState([]);
  const [modifiersError, setModifiersError] = useState('');

  const [connection, setConnection] = useState('connecting');
  const [lastUpdated, setLastUpdated] = useState(null);
  const [refreshing, setRefreshing] = useState(false);
  const [selectedAlert, setSelectedAlert] = useState(null);
  const [showGuide, setShowGuide] = useState(
    () => readStored('authguard-guide-dismissed', 'no') !== 'yes'
  );

  function dismissGuide() {
    setShowGuide(false);
    writeStored('authguard-guide-dismissed', 'yes');
  }

  function openGuide() {
    setShowGuide(true);
    writeStored('authguard-guide-dismissed', 'no');
    navigate('overview');
  }
  const rangeRef = useRef(range);
  rangeRef.current = range;

  const loadModifiers = useCallback(() => {
    api
      .get('/risk-modifiers')
      .then((response) => {
        setModifiers(response.data.modifiers);
        setModifiersError('');
      })
      .catch(() => setModifiersError('Could not load the risk modifiers from the monitoring backend.'));
  }, []);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [summaryResult, alertsResult, eventsResult] = await Promise.allSettled([
      api.get('/dashboard/summary', { params: { range: rangeRef.current } }),
      api.get('/alerts'),
      api.get('/events'),
    ]);

    if (summaryResult.status === 'fulfilled') {
      setSummary(summaryResult.value.data);
      setSummaryError('');
    } else {
      setSummaryError('Could not reach the monitoring backend. Figures may be out of date; AuthGuard will keep retrying.');
    }

    if (alertsResult.status === 'fulfilled') {
      setAlerts(alertsResult.value.data.alerts);
      setAlertsError('');
    } else {
      setAlertsError('Could not load alerts from the monitoring backend.');
    }

    if (eventsResult.status === 'fulfilled') {
      setEvents(eventsResult.value.data.events);
      setEventsError('');
    } else {
      setEventsError('Could not load authentication events from the monitoring backend.');
    }

    const anyOk = [summaryResult, alertsResult, eventsResult].some((r) => r.status === 'fulfilled');
    setConnection(anyOk ? 'live' : 'offline');
    if (anyOk) setLastUpdated(new Date());
    setRefreshing(false);
  }, []);

  // First load, then refresh on a timer while the tab is visible, and
  // straight away when the tab becomes visible again.
  useEffect(() => {
    loadModifiers();
    refresh();
    const timer = setInterval(() => {
      if (document.visibilityState === 'visible') refresh();
    }, REFRESH_INTERVAL_MS);
    const onVisible = () => {
      if (document.visibilityState === 'visible') refresh();
    };
    document.addEventListener('visibilitychange', onVisible);
    return () => {
      clearInterval(timer);
      document.removeEventListener('visibilitychange', onVisible);
    };
  }, [loadModifiers, refresh]);

  useEffect(() => {
    const onHash = () => setPage(pageFromHash());
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  useEffect(() => {
    document.documentElement.dataset.theme = theme;
  }, [theme]);

  // Tab title: page name, the dashboard name, and the number of open
  // Critical alerts so they are visible even from another tab.
  useEffect(() => {
    const label = PAGES.find((p) => p.id === page)?.label ?? 'Overview';
    const openCritical = alerts.filter(
      (a) => a.risk_level === 'Critical' && a.status !== 'resolved'
    ).length;
    document.title = `${openCritical ? `(${openCritical}) ` : ''}${label} | AuthGuard Dashboard`;
  }, [page, alerts]);

  // Keep the open alert in step with refreshed data.
  useEffect(() => {
    if (!selectedAlert) return;
    const fresh = alerts.find((a) => a.alert_id === selectedAlert.alert_id);
    if (fresh && fresh !== selectedAlert) setSelectedAlert(fresh);
  }, [alerts, selectedAlert]);

  function navigate(id) {
    window.location.hash = id;
    setPage(id);
    window.scrollTo(0, 0);
  }

  function changeRange(key) {
    setRange(key);
    rangeRef.current = key;
    writeStored('authguard-range', key);
    refresh();
  }

  function toggleTheme() {
    const next = theme === 'dark' ? 'light' : 'dark';
    setTheme(next);
    writeStored('authguard-theme', next);
  }

  const closeAlert = useCallback(() => setSelectedAlert(null), []);
  const criticalCount = alerts.filter(
    (a) => a.risk_level === 'Critical' && a.status !== 'resolved'
  ).length;

  // Resolve or reopen an alert, then reload so every view shows the change.
  async function changeAlertStatus(alertId, status, note) {
    await api.patch(`/alerts/${alertId}/status`, { status, note });
    await refresh();
  }

  const currentPage = PAGES.find((p) => p.id === page) ?? PAGES[0];

  function renderNavGroup(title, ids) {
    return (
      <div className="nav-group">
        <p className="nav-heading">{title}</p>
        {PAGES.filter((p) => ids.includes(p.id)).map((p) => (
          <a
            key={p.id}
            href={`#${p.id}`}
            className="nav-item"
            aria-current={page === p.id ? 'page' : undefined}
            onClick={(event) => {
              event.preventDefault();
              navigate(p.id);
            }}
          >
            <Icon name={p.icon} />
            <span>{p.label}</span>
            {p.id === 'alerts' && criticalCount > 0 && (
              <span className="nav-count" title="Open Critical alerts in the latest 50">{criticalCount}</span>
            )}
          </a>
        ))}
      </div>
    );
  }

  return (
    <div className="app">
      <a className="skip-link" href="#main">Skip to content</a>

      <aside className="sidebar">
        <a className="brand" href="#overview" onClick={(e) => { e.preventDefault(); navigate('overview'); }}>
          <span className="brand-mark"><Icon name="shield" size={20} /></span>
          <span>
            <span className="brand-name">AuthGuard</span>
            <span className="brand-caption">Authentication monitoring</span>
          </span>
        </a>
        <nav aria-label="Main">
          {renderNavGroup('Monitoring', ['overview', 'alerts', 'events'])}
          {renderNavGroup('Configuration and logic', ['rules', 'scoring'])}
        </nav>
        <p className="sidebar-foot">Times are Malaysia time (UTC+8).</p>
      </aside>

      <div className="workspace">
        <header className="topbar">
          <p className="breadcrumb">
            <span>AuthGuard</span>
            <Icon name="chevron" size={14} />
            <span className="breadcrumb-current">{currentPage.label}</span>
          </p>
          <div className="topbar-tools">
            <span className={`live live-${connection}`} role="status">
              <span className="live-dot" aria-hidden="true" />
              {connection === 'live' && `Updated ${formatTime(lastUpdated)}`}
              {connection === 'connecting' && 'Connecting'}
              {connection === 'offline' && 'Backend unreachable'}
            </span>
            {summary && (
              <span
                className={`scoring-state ${summary.pendingScoring ? 'is-waiting' : ''}`}
                title={HELP.scoring}
              >
                {summary.pendingScoring
                  ? `Scoring: ${summary.pendingScoring} waiting`
                  : 'Scoring OK'}
              </span>
            )}
            <button
              type="button"
              className="icon-button"
              onClick={openGuide}
              aria-label="Show the getting-started guide"
              title="Show the getting-started guide"
            >
              <span className="icon-q" aria-hidden="true">?</span>
            </button>
            <button
              type="button"
              className="icon-button"
              onClick={refresh}
              disabled={refreshing}
              aria-label="Refresh data now"
              title="Refresh data now"
            >
              <span className={refreshing ? 'spin' : ''}><Icon name="refresh" /></span>
            </button>
            <button
              type="button"
              className="icon-button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
              title={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              <Icon name={theme === 'dark' ? 'sun' : 'moon'} />
            </button>
            <span className="user-chip" title="Signed in as the dashboard administrator">
              {user}
            </span>
            <button type="button" className="button" onClick={onSignOut}>
              Sign out
            </button>
          </div>
        </header>

        <main id="main" className="main">
          {page === 'overview' && (
            <OverviewPage
              summary={summary}
              summaryError={summaryError}
              alerts={alerts}
              alertsError={alertsError}
              range={range}
              onRange={changeRange}
              onOpen={setSelectedAlert}
              onNavigate={navigate}
              showGuide={showGuide}
              onDismissGuide={dismissGuide}
            />
          )}
          {page === 'alerts' && (
            <AlertsPage alerts={alerts} alertsError={alertsError} onOpen={setSelectedAlert} />
          )}
          {page === 'events' && <EventsPage events={events} eventsError={eventsError} />}
          {page === 'rules' && <RulesPage />}
          {page === 'scoring' && (
            <ScoringPage modifiers={modifiers} modifiersError={modifiersError} onRetry={loadModifiers} />
          )}
          <footer className="footer">
            AuthGuard refreshes data every {REFRESH_INTERVAL_MS / 1000} seconds while this tab is open.
          </footer>
        </main>
      </div>

      {selectedAlert && (
        <AlertDialog
          alert={selectedAlert}
          onClose={closeAlert}
          onStatusChange={changeAlertStatus}
        />
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// Sign-in screen and session handling around the dashboard
// ---------------------------------------------------------------------------

function LoginPage({ notice, onSignedIn }) {
  const [username, setUsername] = useState('');
  const [password, setPassword] = useState('');
  const [showPassword, setShowPassword] = useState(false);
  const [error, setError] = useState('');
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    document.title = 'Sign in | AuthGuard Dashboard';
  }, []);

  async function submit(event) {
    event.preventDefault();
    setBusy(true);
    setError('');
    try {
      const session = await signIn(username.trim(), password);
      setPassword('');
      onSignedIn(session);
    } catch (err) {
      const status = err.response?.status;
      if (status === 401) setError('Incorrect username or password.');
      else if (status === 429) {
        const minutes = Math.ceil((err.response.data?.retryAfterSeconds || 900) / 60);
        setError(`Too many failed attempts. Try again in about ${minutes} minutes.`);
      } else if (status === 503) {
        setError('Sign-in is not set up on the server yet. Add the dashboard login settings to the backend .env file.');
      } else setError('Could not reach the monitoring backend. Check that it is running.');
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="login-page">
      <main className="login-card" aria-labelledby="login-title">
        <span className="login-mark" aria-hidden="true">
          <Icon name="shield" size={24} />
        </span>
        <h1 id="login-title">AuthGuard Dashboard</h1>
        <p className="login-sub">Sign in to monitor authentication activity.</p>

        {notice && <p className="login-notice" role="status">{notice}</p>}

        <form className="login-form" onSubmit={submit}>
          <label>
            <span>Username</span>
            <input
              type="text"
              autoComplete="username"
              value={username}
              onChange={(e) => setUsername(e.target.value)}
              required
              autoFocus
            />
          </label>
          <label>
            <span>Password</span>
            <span className="login-password">
              <input
                type={showPassword ? 'text' : 'password'}
                autoComplete="current-password"
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                required
              />
              <button
                type="button"
                className="login-eye"
                onClick={() => setShowPassword((v) => !v)}
                aria-label={showPassword ? 'Hide password' : 'Show password'}
                aria-pressed={showPassword}
              >
                {showPassword ? 'Hide' : 'Show'}
              </button>
            </span>
          </label>

          {error && <p className="login-error" role="alert">{error}</p>}

          <button type="submit" className="login-submit" disabled={busy}>
            {busy ? 'Signing in' : 'Sign in'}
          </button>
        </form>

        <p className="login-foot">
          Administrator access only. After 5 failed attempts, sign-in from your network is
          paused for 15 minutes.
        </p>
      </main>
    </div>
  );
}

function Root() {
  const [session, setSession] = useState(loadSession);
  const [notice, setNotice] = useState('');

  // Apply the saved theme on the sign-in screen too.
  useEffect(() => {
    if (!session) {
      document.documentElement.dataset.theme = readStored('authguard-theme', 'light');
    }
  }, [session]);

  useEffect(() => {
    setOnExpired(() => {
      setSession(null);
      setNotice('Your session has ended. Sign in again to continue.');
    });
  }, []);

  // Sign out automatically when the token expires.
  useEffect(() => {
    if (!session) return undefined;
    const ms = new Date(session.expiresAt).getTime() - Date.now();
    const timer = setTimeout(() => {
      clearSession();
      setSession(null);
      setNotice('Your session has ended. Sign in again to continue.');
    }, Math.max(0, Math.min(ms, 2147483000)));
    return () => clearTimeout(timer);
  }, [session]);

  if (!session) {
    return (
      <LoginPage
        notice={notice}
        onSignedIn={(s) => {
          setNotice('');
          setSession(s);
        }}
      />
    );
  }

  return (
    <Dashboard
      user={session.username}
      onSignOut={() => {
        clearSession();
        setSession(null);
        setNotice('You have signed out.');
      }}
    />
  );
}

export default Root;
