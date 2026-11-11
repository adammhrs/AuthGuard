import { useMemo, useState } from 'react';
import {
  ActivityChart,
  AlertTable,
  Figures,
  Icon,
  Notice,
  RiskBadge,
  RiskLevels,
  RuleCounts,
  ScoreBar,
  Section,
} from './components.jsx';
import {
  HELP,
  MODIFIER_INFO,
  RANGES,
  RISK_LEVELS,
  RULES,
  formatDateTime,
  plural,
  riskLevelFor,
  ruleName,
} from './lib.js';

function PageHead({ title, children, actions }) {
  return (
    <header className="page-head">
      <div>
        <h1>{title}</h1>
        {children && <p>{children}</p>}
      </div>
      {actions}
    </header>
  );
}

function RangePicker({ value, onChange }) {
  return (
    <div className="segmented" role="group" aria-label="Reporting period">
      {RANGES.map((range) => (
        <button
          key={range.key}
          type="button"
          aria-pressed={value === range.key}
          onClick={() => onChange(range.key)}
        >
          {range.label}
        </button>
      ))}
    </div>
  );
}

/* ------------------------------------------------------------------ */
/* Overview                                                            */
/* ------------------------------------------------------------------ */

export function OverviewPage({
  summary,
  summaryError,
  alerts,
  alertsError,
  range,
  onRange,
  onOpen,
  onNavigate,
  showGuide,
  onDismissGuide,
}) {
  const rangeInfo = RANGES.find((r) => r.key === range) ?? RANGES[1];
  const period = summary?.period;

  // Highest score first, then most recent, within the selected period.
  // Drawn from the latest 50 alerts returned by the API.
  const since = summary?.range?.since ? new Date(summary.range.since) : null;
  // A search narrows the list to matching accounts or IPs and then shows
  // every match, not only the top five.
  const [queueSearch, setQueueSearch] = useState('');
  const term = queueSearch.trim().toLowerCase();
  const openInPeriod = useMemo(
    () =>
      alerts
        .filter((a) => a.status !== 'resolved')
        .filter((a) => !since || new Date(a.detection_window_end || a.created_at) >= since)
        .sort(
          (a, b) =>
            b.final_score - a.final_score ||
            new Date(b.created_at) - new Date(a.created_at)
        ),
    [alerts, since?.getTime()]
  );
  const queue = useMemo(() => {
    if (!term) return openInPeriod.slice(0, 5);
    return openInPeriod.filter((a) =>
      [a.primary_username, a.source_ip, ruleName(a.threat_type)]
        .filter(Boolean)
        .some((value) => String(value).toLowerCase().includes(term))
    );
  }, [openInPeriod, term]);
  const hiddenCount = term ? 0 : Math.max(0, openInPeriod.length - queue.length);

  const hasData = Boolean(period);
  const pct = (part, whole) => (whole ? (part / whole) * 100 : 0);
  const critical = period?.riskDistribution?.critical ?? 0;
  const failedShare = pct(period?.failedLogins ?? 0, period?.events ?? 0);
  const criticalShare = pct(critical, period?.alerts ?? 0);
  const openAlerts = period?.openAlerts ?? 0;
  const openCritical = period?.openCritical ?? 0;


  // One plain sentence that answers "do I need to act?"
  let status = null;
  if (hasData) {
    if (openCritical > 0) {
      status = {
        tone: 'critical',
        title: `${plural(openCritical, 'Critical alert')} ${openCritical === 1 ? 'needs' : 'need'} review.`,
        text: `${plural(openAlerts, 'open alert')} in ${rangeInfo.sentence}. Start with the top of the list below.`,
      };
    } else if (openAlerts > 0) {
      status = {
        tone: 'medium',
        title: `${plural(openAlerts, 'open alert')} to review, none Critical.`,
        text: 'Check the list below when you have time, and resolve the ones you have handled.',
      };
    } else {
      status = {
        tone: 'low',
        title: 'All clear.',
        text: `No open alerts in ${rangeInfo.sentence}.`,
      };
    }
  }

  return (
    <>
      <PageHead
        title="Overview"
        actions={<RangePicker value={range} onChange={onRange} />}
      >
        Authentication activity and alerts for {rangeInfo.sentence}.
      </PageHead>

      {/* On tablets and phones the page is one long column, so a second
          copy of the period buttons stays pinned under the top bar. The
          figures and charts can then be watched while switching period. */}
      <div className="range-bar">
        <span>Showing {rangeInfo.sentence}</span>
        <RangePicker value={range} onChange={onRange} />
      </div>

      {summaryError && <Notice>{summaryError}</Notice>}

      {showGuide && (
        <section className="guide" aria-labelledby="guide-title">
          <div className="guide-head">
            <h2 id="guide-title">New here? Three steps</h2>
            <button type="button" className="button" onClick={onDismissGuide}>
              Got it
            </button>
          </div>
          <ol className="guide-steps">
            <li>
              <strong>Read the status line.</strong> It tells you whether anything
              needs your attention right now.
            </li>
            <li>
              <strong>Open the top alert in Needs attention.</strong> It explains what
              happened, why it scored what it did, and what to do.
            </li>
            <li>
              <strong>Mark it as resolved</strong> once you have dealt with it. Look for
              the <span className="guide-q">?</span> buttons if a term is unfamiliar.
            </li>
          </ol>
        </section>
      )}

      {status && (
        <section className={`status-line tone-${status.tone}`} role="status">
          <span className="status-line-icon" aria-hidden="true">
            <Icon name={status.tone === 'low' ? 'check' : 'alerts'} size={20} />
          </span>
          <div>
            <p className="status-line-title">{status.title}</p>
            <p className="status-line-text">{status.text}</p>
          </div>
          {openAlerts > 0 && (
            <button
              type="button"
              className="button status-line-action"
              onClick={() => {
                const first = queue[0];
                if (first) onOpen(first);
                else onNavigate('alerts');
              }}
            >
              Review top alert
            </button>
          )}
        </section>
      )}

      <Figures
        label="Figures for the selected period"
        items={[
          {
            label: 'Authentication events',
            icon: 'login',
            pill: rangeInfo.label,
            tone: 'accent',
            value: period?.events,
            note: 'Sign-ins and password resets',
          },
          {
            label: 'Failed logins',
            icon: 'failed',
            pill: rangeInfo.label,
            tone: 'high',
            value: period?.failedLogins,
            note: 'Wrong password or unknown account',
            help: HELP.failedLogins,
            bar: hasData ? failedShare : undefined,
            barLabel: 'of all events',
          },
          {
            label: 'Alerts',
            icon: 'flag',
            pill: hasData ? `${openAlerts} open` : rangeInfo.label,
            tone: 'accent',
            value: period?.alerts,
            note: 'Raised by the detection rules',
            help: HELP.alerts,
          },
          {
            label: 'Critical alerts',
            icon: 'critical',
            pill: !hasData
              ? rangeInfo.label
              : openCritical
                ? `${openCritical} open`
                : critical
                  ? 'All resolved'
                  : 'None',
            tone: !hasData ? 'neutral' : openCritical ? 'critical' : 'low',
            value: hasData ? critical : undefined,
            note: 'Score of 75 or more',
            help: HELP.critical,
            bar: hasData ? criticalShare : undefined,
            barLabel: 'of all alerts',
          },
        ]}
      />

      <div className="overview-grid">
        <Section title="Risk levels" description={`Alerts in ${rangeInfo.sentence}.`} help={HELP.riskLevels}>
          <RiskLevels distribution={period?.riskDistribution} />
        </Section>

        <Section
          className="queue-section"
          title="Needs attention"
          description={`Open alerts in ${rangeInfo.sentence}, highest score first.`}
          actions={
            <button type="button" className="text-button" onClick={() => onNavigate('alerts')}>
              View all
            </button>
          }
        >
          {alertsError && <Notice>{alertsError}</Notice>}
          {!alertsError && (openInPeriod.length > 0 || term) && (
            <label className="queue-search">
              <span className="sr-only">Find an account</span>
              <Icon name="search" size={15} />
              <input
                type="search"
                placeholder="Find an account, e.g. Toyota"
                value={queueSearch}
                onChange={(e) => setQueueSearch(e.target.value)}
              />
            </label>
          )}
          {!alertsError && queue.length === 0 && (
            <p className="empty">
              {term
                ? `No open alert matches "${queueSearch.trim()}" in ${rangeInfo.sentence}. If you already resolved it, it is on the Alerts page.`
                : alerts.length === 0
                  ? 'No alerts yet. Alerts appear here when a detection rule matches.'
                  : `No open alerts in ${rangeInfo.sentence}. Resolved alerts are on the Alerts page.`}
            </p>
          )}
          <ol className="queue">
            {queue.map((alert) => {
              const level = riskLevelFor(alert.final_score);
              return (
                <li key={alert.alert_id} className={`queue-item risk-${level.key}`}>
                  <button type="button" className="queue-button" onClick={() => onOpen(alert)}>
                    <span className="queue-icon">
                      <Icon name={level.key === 'critical' || level.key === 'high' ? 'alerts' : 'flag'} size={16} />
                    </span>
                    <span className="queue-main">
                      <span className="queue-title">{ruleName(alert.threat_type)}</span>
                      <span className="queue-meta">
                        {alert.primary_username || 'Several accounts'}
                        {alert.source_ip ? ` · ${alert.source_ip}` : ''}
                        {' · '}
                        {formatDateTime(alert.detection_window_end || alert.created_at)}
                      </span>
                      <ScoreBar
                        base={alert.base_score}
                        modifiers={alert.modifier_total}
                        final={alert.final_score}
                      />
                    </span>
                    <span className="queue-score">
                      <strong>{alert.final_score}</strong>
                      <RiskBadge level={alert.risk_level} />
                    </span>
                  </button>
                </li>
              );
            })}
          </ol>
          {hiddenCount > 0 && (
            <p className="queue-more">
              {hiddenCount} more open {hiddenCount === 1 ? 'alert' : 'alerts'}. Search above or select View all.
            </p>
          )}
        </Section>

        <Section title="Alerts by rule" description={`Alerts in ${rangeInfo.sentence}.`}>
          <RuleCounts counts={period?.alertsByThreatType} rules={RULES} />
          <p className="side-note">
            Select <span className="guide-q">?</span> next to a rule to see what it
            detects in plain words.
          </p>
        </Section>
      </div>

      <Section
        title="Activity"
        description={`Logins per ${summary?.range?.unit === 'hour' ? 'hour' : 'day'}, Malaysia time.${range === 'all' ? ' Shows up to the latest 120 days.' : ''}`}
      >
        <ActivityChart buckets={summary?.activity} unit={summary?.range?.unit} />
      </Section>

      <Section
        title="Latest alerts"
        actions={
          <button type="button" className="text-button" onClick={() => onNavigate('alerts')}>
            All alerts
          </button>
        }
      >
        {alerts.length > 0 ? (
          <AlertTable alerts={alerts.slice(0, 8)} onOpen={onOpen} columns="compact" />
        ) : (
          !alertsError && <p className="empty">No alerts yet.</p>
        )}
      </Section>
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Alerts                                                              */
/* ------------------------------------------------------------------ */

export function AlertsPage({ alerts, alertsError, onOpen }) {
  const [level, setLevel] = useState('all');
  const [rule, setRule] = useState('all');
  const [status, setStatus] = useState('all');

  const counts = useMemo(() => {
    const c = { all: alerts.length, early: 0, open: 0, resolved: 0, openCritical: 0 };
    RISK_LEVELS.forEach((l) => {
      c[l.key] = 0;
    });
    alerts.forEach((a) => {
      c[String(a.risk_level).toLowerCase()] += 1;
      if (a.is_early_warning) c.early += 1;
      if (a.status === 'resolved') c.resolved += 1;
      else {
        c.open += 1;
        if (a.risk_level === 'Critical') c.openCritical += 1;
      }
    });
    return c;
  }, [alerts]);

  const shown = alerts.filter(
    (a) =>
      (level === 'all' || String(a.risk_level).toLowerCase() === level) &&
      (rule === 'all' || a.threat_type === rule) &&
      (status === 'all' || (status === 'resolved') === (a.status === 'resolved'))
  );

  return (
    <>
      <PageHead title="Alerts">
        Select an alert to see how its score was built and what to do next.
      </PageHead>

      <Figures
        label="Alert counts"
        items={[
          { label: 'Alerts shown', icon: 'flag', tone: 'accent', pill: 'Latest 50', value: counts.all, note: 'Most recent first' },
          { label: 'Open', icon: 'alerts', tone: counts.open ? 'high' : 'low', pill: 'To review', value: counts.open, bar: counts.all ? (counts.open / counts.all) * 100 : 0, barLabel: 'of alerts shown are open', note: 'Not resolved yet' },
          { label: 'Open critical', icon: 'critical', tone: counts.openCritical ? 'critical' : 'low', pill: 'Score 75+', value: counts.openCritical, note: 'Highest priority to review' },
          { label: 'Resolved', icon: 'check', tone: 'low', pill: 'Closed', value: counts.resolved, bar: counts.all ? (counts.resolved / counts.all) * 100 : 0, barLabel: 'of alerts shown are resolved', note: 'Marked as resolved' },
        ]}
      />

      <Section
        title={plural(shown.length, 'alert')}
        actions={
          <div className="filters">
            <label>
              <span>Status</span>
              <select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="all">All statuses</option>
                <option value="open">Open</option>
                <option value="resolved">Resolved</option>
              </select>
            </label>
            <label>
              <span>Risk</span>
              <select value={level} onChange={(e) => setLevel(e.target.value)}>
                <option value="all">All levels</option>
                {RISK_LEVELS.map((l) => (
                  <option key={l.key} value={l.key}>{l.label}</option>
                ))}
              </select>
            </label>
            <label>
              <span>Rule</span>
              <select value={rule} onChange={(e) => setRule(e.target.value)}>
                <option value="all">All rules</option>
                {RULES.map((r) => (
                  <option key={r.code} value={r.code}>{r.name}</option>
                ))}
              </select>
            </label>
          </div>
        }
      >
        {alertsError ? (
          <Notice>{alertsError}</Notice>
        ) : shown.length === 0 ? (
          <p className="empty">
            {alerts.length === 0 ? 'No alerts yet.' : 'No alerts match these filters.'}
          </p>
        ) : (
          <AlertTable alerts={shown} onOpen={onOpen} />
        )}
      </Section>
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Authentication events                                               */
/* ------------------------------------------------------------------ */

export function EventsPage({ events, eventsError }) {
  const [search, setSearch] = useState('');
  const [status, setStatus] = useState('all');

  const term = search.trim().toLowerCase();
  const shown = events.filter((event) => {
    const matchesSearch =
      !term ||
      (event.username || '').toLowerCase().includes(term) ||
      (event.source_ip || '').toLowerCase().includes(term) ||
      (event.device_id || '').toLowerCase().includes(term);
    const matchesStatus =
      status === 'all' ||
      (status === 'reset' ? event.event_type === 'password_reset' : event.login_status === status);
    return matchesSearch && matchesStatus;
  });

  const failed = events.filter((e) => e.login_status === 'failed').length;
  const succeeded = events.filter((e) => e.login_status === 'success').length;
  const unknownDevice = events.filter((e) => e.is_known_device === false).length;

  return (
    <>
      <PageHead title="Authentication events">
        Every login and password reset reported by the monitored application. Device and
        off-hours flags are worked out by AuthGuard when the event arrives.
      </PageHead>

      <Figures
        label="Event counts"
        items={[
          { label: 'Events shown', icon: 'events', tone: 'accent', pill: 'Latest 200', value: events.length, note: 'Most recent first' },
          { label: 'Successful logins', icon: 'check', tone: 'low', pill: 'Succeeded', value: succeeded, bar: events.length ? (succeeded / events.length) * 100 : 0, barLabel: 'of events shown', note: 'Correct password' },
          { label: 'Failed logins', icon: 'failed', tone: 'critical', pill: 'Failed', value: failed, bar: events.length ? (failed / events.length) * 100 : 0, barLabel: 'of events shown', note: 'Wrong password or unknown account' },
          { label: 'From unknown devices', icon: 'device', tone: 'medium', pill: 'New device', value: unknownDevice, bar: events.length ? (unknownDevice / events.length) * 100 : 0, barLabel: 'of events shown', note: 'No earlier successful login on that device' },
        ]}
      />

      <Section
        title={`${shown.length} of ${plural(events.length, 'event')}`}
        actions={
          <div className="filters">
            <label className="search">
              <span>Search</span>
              <input
                type="search"
                placeholder="Username, IP or device"
                value={search}
                onChange={(e) => setSearch(e.target.value)}
              />
            </label>
            <label>
              <span>Show</span>
              <select value={status} onChange={(e) => setStatus(e.target.value)}>
                <option value="all">All events</option>
                <option value="success">Successful logins</option>
                <option value="failed">Failed logins</option>
                <option value="reset">Password resets</option>
              </select>
            </label>
          </div>
        }
      >
        {eventsError ? (
          <Notice>{eventsError}</Notice>
        ) : shown.length === 0 ? (
          <p className="empty">
            {events.length === 0 ? 'No events recorded yet.' : 'No events match your search.'}
          </p>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Time</th>
                  <th scope="col">Account</th>
                  <th scope="col">Event</th>
                  <th scope="col">Source IP</th>
                  <th scope="col">Device</th>
                  <th scope="col">Context</th>
                </tr>
              </thead>
              <tbody>
                {shown.map((event) => (
                  <tr key={event.event_id}>
                    <td className="nowrap">{formatDateTime(event.event_timestamp)}</td>
                    <td>
                      {event.username || '—'}
                      {event.user_role === 'privileged' && <span className="tag">Privileged</span>}
                    </td>
                    <td>
                      {event.event_type === 'password_reset' ? (
                        'Password reset'
                      ) : (
                        <span className={`outcome outcome-${event.login_status}`}>
                          {event.login_status === 'success' ? 'Login succeeded' : 'Login failed'}
                        </span>
                      )}
                    </td>
                    <td className="mono">{event.source_ip || '—'}</td>
                    <td className="mono device">{event.device_id || '—'}</td>
                    <td className="context">
                      {event.is_known_device === false && <span className="tag">Unknown device</span>}
                      {event.is_off_hours && <span className="tag">Off-hours</span>}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </Section>
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Detection rules                                                     */
/* ------------------------------------------------------------------ */

export function RulesPage() {
  return (
    <>
      <PageHead title="Detection rules">
        AuthGuard checks every failed login and every successful privileged login against
        these four rules. Windows look back five minutes from each event, including both ends.
      </PageHead>

      <Section>
        <div className="table-wrap">
          <table className="table rules-table">
            <thead>
              <tr>
                <th scope="col">Rule</th>
                <th scope="col">Matches when</th>
                <th scope="col">Window</th>
                <th scope="col" className="num">Base score</th>
                <th scope="col">Starts at</th>
                <th scope="col">MITRE ATT&amp;CK</th>
              </tr>
            </thead>
            <tbody>
              {RULES.map((rule) => (
                <tr key={rule.code}>
                  <td>
                    <strong>{rule.name}</strong>
                    <span className="cell-note">{rule.note}</span>
                  </td>
                  <td>{rule.condition}</td>
                  <td className="nowrap">{rule.window}</td>
                  <td className="num strong">{rule.baseScore}</td>
                  <td><RiskBadge level={riskLevelFor(rule.baseScore).label} /></td>
                  <td>
                    {rule.mitre ? (
                      <>
                        <span className="mono">{rule.mitre.id}</span>
                        <span className="muted"> {rule.mitre.name}</span>
                      </>
                    ) : (
                      <span className="muted">None (early warning)</span>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </Section>

      <Section title="Things to know">
        <ul className="plain-list">
          <li>
            A single-source attack first matches Failed Login Burst (at 3 failures) and then
            Brute Force (at 5), so it produces an early warning followed by a higher-risk alert.
          </li>
          <li>
            When a new match shares events with an open threat of the same type, the events join
            that threat, so one alert can cover an attack that lasts longer than five minutes.
          </li>
          <li>
            Spraying spread across many IP addresses, and attacks slow enough that fewer attempts
            than the threshold fall inside any five minutes, are not detected by these rules.
          </li>
          <li>Thresholds are configurable constants. They have not been tuned on real traffic.</li>
        </ul>
      </Section>
    </>
  );
}

/* ------------------------------------------------------------------ */
/* Risk scoring                                                        */
/* ------------------------------------------------------------------ */

export function ScoringPage({ modifiers, modifiersError, onRetry }) {
  const [baseScore, setBaseScore] = useState(70);
  const [selected, setSelected] = useState(['off_hours_login']);

  const applied = modifiers.filter(
    (m) =>
      selected.includes(m.modifier_code) &&
      MODIFIER_INFO[m.modifier_code]?.applied !== false
  );
  const modifierTotal = applied.reduce((n, m) => n + Number(m.weight), 0);
  const raw = baseScore + modifierTotal;
  const final = Math.min(100, raw);
  const level = riskLevelFor(final);

  return (
    <>
      <PageHead title="Risk scoring">
        Each alert starts from its rule&apos;s base score. Contextual modifiers found in the
        threat&apos;s events are added, and the total is capped at 100.
      </PageHead>

      <Section className="formula-section">
        <p className="formula">
          Final score = min(100, base score + sum of applicable modifiers)
        </p>
        <ul className="level-scale">
          {[...RISK_LEVELS].reverse().map((l, i, arr) => (
            <li key={l.key}>
              <RiskBadge level={l.label} />
              <span className="mono">
                {l.min}–{i < arr.length - 1 ? arr[i + 1].min - 1 : 100}
              </span>
            </li>
          ))}
        </ul>
      </Section>

      <Section
        title="Contextual modifiers"
        description="Weights are read from the risk_modifiers table in the database."
      >
        {modifiersError ? (
          <Notice>
            {modifiersError}{' '}
            <button type="button" className="text-button" onClick={onRetry}>
              Try again
            </button>
          </Notice>
        ) : (
          <div className="table-wrap">
            <table className="table">
              <thead>
                <tr>
                  <th scope="col">Modifier</th>
                  <th scope="col" className="num">Weight</th>
                  <th scope="col">Added when</th>
                  <th scope="col">Why it matters</th>
                </tr>
              </thead>
              <tbody>
                {modifiers.map((m) => {
                  const info = MODIFIER_INFO[m.modifier_code];
                  return (
                    <tr key={m.modifier_code} className={info?.applied === false ? 'is-inactive' : ''}>
                      <td>
                        <strong>{info?.title ?? m.modifier_code}</strong>
                        <span className="cell-note mono">{m.modifier_code}</span>
                        {info?.applied === false && <span className="tag">Not applied yet</span>}
                      </td>
                      <td className="num strong">+{m.weight}</td>
                      <td>{info?.trigger ?? m.description}</td>
                      <td>{info?.why ?? ''}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Section>

      <Section
        title="Risk score calculator"
        description="Choose a base score and contextual modifiers to see how the final score changes."
      >
        <div className="calculator">
          <div className="calc-input">
            <label className="slider-label" htmlFor="base-score">
              Base score <strong>{baseScore}</strong>
            </label>
            <input
              id="base-score"
              className="slider"
              type="range"
              min="0"
              max="100"
              value={baseScore}
              onChange={(e) => setBaseScore(Number(e.target.value))}
              style={{ '--fill': `${baseScore}%` }}
            />
            <div className="slider-presets" aria-label="Base scores used by the rules">
              {RULES.map((r) => (
                <button
                  key={r.code}
                  type="button"
                  className={baseScore === r.baseScore ? 'is-on' : ''}
                  onClick={() => setBaseScore(r.baseScore)}
                >
                  {r.name} <strong>{r.baseScore}</strong>
                </button>
              ))}
            </div>

            <fieldset>
              <legend>Contextual modifiers</legend>
              {modifiers.map((m) => {
                const inactive = MODIFIER_INFO[m.modifier_code]?.applied === false;
                return (
                  <label
                    key={m.modifier_code}
                    className={`choice ${inactive ? 'is-excluded' : ''}`}
                  >
                    <input
                      type="checkbox"
                      disabled={inactive}
                      checked={!inactive && selected.includes(m.modifier_code)}
                      onChange={(e) =>
                        setSelected((current) =>
                          e.target.checked
                            ? [...current, m.modifier_code]
                            : current.filter((c) => c !== m.modifier_code)
                        )
                      }
                    />
                    <span>
                      {MODIFIER_INFO[m.modifier_code]?.title ?? m.modifier_code}
                      {inactive && <span className="cell-note">Not applied by the current scoring</span>}
                    </span>
                    <span className="choice-value">+{m.weight}</span>
                  </label>
                );
              })}
            </fieldset>
          </div>

          <div className={`calc-result risk-${level.key}`} aria-live="polite">
            <span className="calc-result-label">Calculated final score</span>
            <div className="score-final">
              <span className="score-final-number">{final}</span>
              <span className="score-final-of">/100</span>
              <RiskBadge level={level.label} />
            </div>
            <div className="score-progress score-progress-large">
              <span style={{ width: `${final}%` }} />
            </div>
            <p className="calc-sum">
              {baseScore}
              {applied.map((m) => ` + ${m.weight}`).join('')} = {raw}
              {raw > 100 ? ', capped at 100' : ''}
            </p>
            <p className="dialog-note">
              Base score plus the selected modifier weights, capped at 100. This is a
              demonstration only; it does not create or change an alert. For Suspicious
              Privileged Login, the real scoring never adds Privileged account or Unknown
              device, because the rule already requires them.
            </p>
          </div>
        </div>
      </Section>
    </>
  );
}
