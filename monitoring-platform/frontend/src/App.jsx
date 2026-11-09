import { useCallback, useEffect, useRef, useState } from 'react';
import axios from 'axios';
import './App.css';
import { AlertDialog } from './components.jsx';
import { API_BASE, PAGES, RANGES, REFRESH_INTERVAL_MS, formatTime } from './lib.js';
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

  return (
    <div className="app">
      <a className="skip-link" href="#main">Skip to content</a>
      <header className="topbar">
        <div className="topbar-inner">
          <a className="wordmark" href="#overview" onClick={() => navigate('overview')}>
            AuthGuard
          </a>

          <nav className="nav" aria-label="Main">
            {PAGES.map((p) => (
              <a
                key={p.id}
                href={`#${p.id}`}
                className="nav-link"
                aria-current={page === p.id ? 'page' : undefined}
                onClick={(event) => {
                  event.preventDefault();
                  navigate(p.id);
                }}
              >
                {p.label}
              </a>
            ))}
          </nav>

          <div className="topbar-tools">
            <span className={`live live-${connection}`} role="status">
              <span className="live-dot" aria-hidden="true" />
              {connection === 'live' && `Updated ${formatTime(lastUpdated)}`}
              {connection === 'connecting' && 'Connecting'}
              {connection === 'offline' && 'Backend unreachable'}
            </span>
            <button type="button" className="button" onClick={refresh} disabled={refreshing}>
              {refreshing ? 'Refreshing' : 'Refresh'}
            </button>
            <button
              type="button"
              className="button"
              onClick={toggleTheme}
              aria-label={`Switch to ${theme === 'dark' ? 'light' : 'dark'} theme`}
            >
              {theme === 'dark' ? 'Light' : 'Dark'}
            </button>
          </div>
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
      </main>

      <footer className="footer">
        <p>
          AuthGuard monitors authentication events from the connected application. Times are
          Malaysia time (UTC+8). Data refreshes every {REFRESH_INTERVAL_MS / 1000} seconds.
        </p>
      </footer>

      {selectedAlert && <AlertDialog alert={selectedAlert} onClose={closeAlert} />}
    </div>
  );
}

export default App;
