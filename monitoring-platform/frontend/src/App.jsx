import { useCallback, useEffect, useRef, useState } from 'react';
import axios from 'axios';
import './App.css';
import { AlertDialog, Icon } from './components.jsx';
import { API_BASE, HELP, PAGES, RANGES, REFRESH_INTERVAL_MS, formatTime } from './lib.js';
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

function App() {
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
    axios
      .get(`${API_BASE}/risk-modifiers`)
      .then((response) => {
        setModifiers(response.data.modifiers);
        setModifiersError('');
      })
      .catch(() => setModifiersError('Could not load the risk modifiers from the monitoring backend.'));
  }, []);

  const refresh = useCallback(async () => {
    setRefreshing(true);
    const [summaryResult, alertsResult, eventsResult] = await Promise.allSettled([
      axios.get(`${API_BASE}/dashboard/summary`, { params: { range: rangeRef.current } }),
      axios.get(`${API_BASE}/alerts`),
      axios.get(`${API_BASE}/events`),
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
    await axios.patch(`${API_BASE}/alerts/${alertId}/status`, { status, note });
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

export default App;
