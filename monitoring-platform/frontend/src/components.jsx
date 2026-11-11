import { useEffect, useRef, useState } from 'react';
import {
  HELP,
  RISK_LEVELS,
  alertRef,
  formatDateTime,
  riskLevelFor,
  ruleName,
} from './lib.js';

const ICON_PATHS = {
  search: 'M11 4a7 7 0 1 0 0 14 7 7 0 0 0 0-14zM20 20l-4-4',
  overview: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
  alerts: 'M12 3 2 20h20L12 3zM12 10v4M12 17.5v.5',
  events: 'M12 7v5l3 2M21 12a9 9 0 1 1-18 0 9 9 0 0 1 18 0z',
  rules: 'M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3zM9 12l2 2 4-4',
  scoring: 'M4 7h10M18 7h2M4 17h4M12 17h8M16 4v6M10 14v6',
  refresh: 'M20 11a8 8 0 0 0-14.6-4.5M4 4v3h3M4 13a8 8 0 0 0 14.6 4.5M20 20v-3h-3',
  sun: 'M12 8a4 4 0 1 0 0 8 4 4 0 0 0 0-8zM12 2v2M12 20v2M2 12h2M20 12h2M4.9 4.9l1.4 1.4M17.7 17.7l1.4 1.4M4.9 19.1l1.4-1.4M17.7 6.3l1.4-1.4',
  moon: 'M20 14.5A8 8 0 1 1 9.5 4a6.5 6.5 0 0 0 10.5 10.5z',
  login: 'M14 4h4a2 2 0 0 1 2 2v12a2 2 0 0 1-2 2h-4M10 16l4-4-4-4M14 12H4',
  failed: 'M12 21a9 9 0 1 0 0-18 9 9 0 0 0 0 18zM15 9l-6 6M9 9l6 6',
  flag: 'M5 21V4M5 4h11l-2 4 2 4H5',
  critical: 'M8 3h8l5 5v8l-5 5H8l-5-5V8l5-5zM12 8v5M12 16v.5',
  pending: 'M7 3h10M7 21h10M8 3c0 4 8 5 8 9s-8 5-8 9M16 3c0 4-8 5-8 9',
  check: 'M5 12l4 4 10-10',
  device: 'M5 4h14v11H5zM2 19h20',
  shield: 'M12 3 4 6v6c0 4.5 3.4 8.3 8 9 4.6-.7 8-4.5 8-9V6l-8-3z',
  chevron: 'M9 6l6 6-6 6',
};

export function Icon({ name, size = 18 }) {
  return (
    <svg
      className="icon"
      width={size}
      height={size}
      viewBox="0 0 24 24"
      fill="none"
      stroke="currentColor"
      strokeWidth="1.8"
      strokeLinecap="round"
      strokeLinejoin="round"
      aria-hidden="true"
      focusable="false"
    >
      <path d={ICON_PATHS[name] || ICON_PATHS.overview} />
    </svg>
  );
}

// A small "?" button that shows a one-sentence explanation on hover, focus
// or tap.
export function HelpTip({ text, label = 'What does this mean?' }) {
  const [open, setOpen] = useState(false);
  const id = useRef(`help-${Math.random().toString(36).slice(2, 9)}`).current;
  return (
    <span
      className={`help ${open ? 'is-open' : ''}`}
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        type="button"
        className="help-button"
        aria-label={label}
        aria-describedby={id}
        aria-expanded={open}
        onClick={(e) => {
          e.stopPropagation();
          setOpen((v) => !v);
        }}
        onFocus={() => setOpen(true)}
        onBlur={() => setOpen(false)}
      >
        ?
      </button>
      <span role="tooltip" id={id} className="help-bubble">
        {text}
      </span>
    </span>
  );
}

export function StatusBadge({ alert }) {
  if (alert.status === 'resolved') {
    return <span className="status-badge status-resolved">Resolved</span>;
  }
  return (
    <span className="status-badge status-open">
      {alert.reopened_at && alert.resolved_at ? 'Reopened' : 'Open'}
    </span>
  );
}

export function RiskBadge({ level }) {
  const key = String(level || 'low').toLowerCase();
  return <span className={`risk-badge risk-${key}`}>{level || '—'}</span>;
}

// The score drawn as base (grey) + context (risk colour) on a 0–100 scale.
export function ScoreBar({ base, modifiers, final, size = 'normal' }) {
  const baseValue = Math.max(0, Math.min(100, Number(base) || 0));
  const finalValue = Math.max(0, Math.min(100, Number(final) || 0));
  const contextValue = Math.max(0, finalValue - baseValue);
  const raw = baseValue + (Number(modifiers) || 0);
  const level = riskLevelFor(finalValue);

  return (
    <div
      className={`score-bar score-bar-${size} risk-${level.key}`}
      role="img"
      aria-label={`Base ${baseValue} plus context ${Number(modifiers) || 0}, final score ${finalValue} of 100${raw > 100 ? ', capped' : ''}`}
    >
      <div className="score-bar-track">
        <span className="score-bar-base" style={{ width: `${baseValue}%` }} />
        <span
          className="score-bar-context"
          style={{ left: `${baseValue}%`, width: `${contextValue}%` }}
        />
      </div>
    </div>
  );
}

// Row of stat cards: icon, status pill, value, note and an optional bar.
export function Figures({ items, label }) {
  return (
    <section className="stat-grid" aria-label={label}>
      {items.map((item) => (
        <article className={`stat-card tone-${item.tone || 'neutral'}`} key={item.label}>
          <div className="stat-top">
            <span className="stat-icon">
              <Icon name={item.icon || 'overview'} />
            </span>
            {item.pill && <span className="stat-pill">{item.pill}</span>}
          </div>
          <p className="stat-label">
            {item.label}
            {item.help && <HelpTip text={item.help} label={`About ${item.label}`} />}
          </p>
          <p className="stat-value">{item.value ?? '—'}</p>
          {item.note && <p className="stat-note">{item.note}</p>}
          {typeof item.bar === 'number' && (
            <div className="stat-bar-row">
              <span className="stat-bar" aria-hidden="true">
                <span style={{ width: `${Math.max(0, Math.min(100, item.bar))}%` }} />
              </span>
              <span className="stat-bar-caption">
                <strong>{Math.round(item.bar)}%</strong> {item.barLabel}
              </span>
            </div>
          )}
        </article>
      ))}
    </section>
  );
}

export function Section({ title, description, actions, children, className = '', help }) {
  return (
    <section className={`section ${className}`}>
      {(title || actions) && (
        <header className="section-head">
          <div>
            {title && (
              <h2>
                {title}
                {help && <HelpTip text={help} label={`About ${title}`} />}
              </h2>
            )}
            {description && <p>{description}</p>}
          </div>
          {actions && <div className="section-actions">{actions}</div>}
        </header>
      )}
      {children}
    </section>
  );
}

export function Notice({ tone = 'error', children }) {
  return (
    <div className={`notice notice-${tone}`} role={tone === 'error' ? 'alert' : 'status'}>
      {children}
    </div>
  );
}

// Ring chart of alerts by risk level, with a legend.
export function RiskLevels({ distribution }) {
  const total = RISK_LEVELS.reduce((n, l) => n + (distribution?.[l.key] ?? 0), 0);
  const highOrCritical = (distribution?.critical ?? 0) + (distribution?.high ?? 0);
  const radius = 62;
  const circumference = 2 * Math.PI * radius;
  let offset = 0;

  return (
    <div className="risk-levels">
      <div className="ring">
        <svg viewBox="0 0 160 160" role="img" aria-label={`${total} alerts by risk level`}>
          <circle cx="80" cy="80" r={radius} className="ring-track" />
          {total > 0 &&
            RISK_LEVELS.map((level) => {
              const value = distribution?.[level.key] ?? 0;
              if (!value) return null;
              const length = (value / total) * circumference;
              const gap = total === value ? 0 : 2;
              const el = (
                <circle
                  key={level.key}
                  cx="80"
                  cy="80"
                  r={radius}
                  className={`ring-part risk-${level.key}`}
                  strokeDasharray={`${Math.max(0, length - gap)} ${circumference}`}
                  strokeDashoffset={-offset}
                  transform="rotate(-90 80 80)"
                />
              );
              offset += length;
              return el;
            })}
        </svg>
        <div className="ring-centre">
          <span className="ring-value">{total}</span>
          <span className="ring-caption">alerts</span>
        </div>
      </div>
      <p className="ring-note">
        {total
          ? `${Math.round((highOrCritical / total) * 100)}% are High or Critical`
          : 'No alerts in this period'}
      </p>
      <ul className="level-list">
        {RISK_LEVELS.map((level) => {
          const value = distribution?.[level.key] ?? 0;
          return (
            <li key={level.key}>
              <span className={`level-swatch risk-${level.key}`} />
              <span className="level-name">{level.label}</span>
              <span className="level-count">{value}</span>
            </li>
          );
        })}
      </ul>
    </div>
  );
}

export function RuleCounts({ counts, rules }) {
  const max = Math.max(1, ...rules.map((r) => counts?.[r.code] ?? 0));
  return (
    <ul className="rule-counts">
      {rules.map((rule) => {
        const value = counts?.[rule.code] ?? 0;
        return (
          <li key={rule.code}>
            <span className="rule-counts-name">
              {rule.name}
              {HELP[rule.code] && <HelpTip text={HELP[rule.code]} label={`About ${rule.name}`} />}
            </span>
            <span className="rule-counts-bar" aria-hidden="true">
              <span style={{ width: `${(value / max) * 100}%` }} />
            </span>
            <span className="rule-counts-value">{value}</span>
          </li>
        );
      })}
    </ul>
  );
}

const hourLabel = new Intl.DateTimeFormat('en-GB', { hour: '2-digit', minute: '2-digit', hour12: false, timeZone: 'UTC' });
const dayLabel = new Intl.DateTimeFormat('en-GB', { day: 'numeric', month: 'short', timeZone: 'UTC' });

// Bucket strings from the API are local (Malaysia) times without an offset.
// Parse them as UTC and format in UTC so the wall-clock value is kept as is.
function bucketDate(bucket) {
  return new Date(`${bucket}Z`);
}

export function ActivityChart({ buckets, unit }) {
  // Draw at the real pixel width so text and bars keep their size on any screen.
  const wrapRef = useRef(null);
  const [width, setWidth] = useState(960);

  useEffect(() => {
    const el = wrapRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return undefined;
    const observer = new ResizeObserver(([entry]) => {
      setWidth(Math.max(280, Math.round(entry.contentRect.width)));
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  if (!buckets || buckets.length === 0) {
    return (
      <figure className="activity" ref={wrapRef}>
        <p className="empty">No activity recorded for this period.</p>
      </figure>
    );
  }

  const barArea = 150;
  const alertRow = 26;
  const labelRow = 22;
  const height = barArea + alertRow + labelRow;
  const step = width / buckets.length;
  const barWidth = Math.max(2, Math.min(28, step * 0.62));
  const maxEvents = Math.max(1, ...buckets.map((b) => b.failed + b.succeeded));
  const labelEvery = Math.max(1, Math.ceil(56 / step));
  const format = (b) =>
    unit === 'hour' ? hourLabel.format(bucketDate(b)) : dayLabel.format(bucketDate(b));
  const totalFailed = buckets.reduce((n, b) => n + b.failed, 0);
  const totalAlerts = buckets.reduce((n, b) => n + b.alerts, 0);

  return (
    <figure className="activity" ref={wrapRef}>
      <svg
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label={`${totalFailed} failed logins and ${totalAlerts} alerts across ${buckets.length} ${unit === 'hour' ? 'hours' : 'days'}`}
      >
        <line x1="0" x2={width} y1={barArea + 0.5} y2={barArea + 0.5} className="activity-axis" />
        {buckets.map((b, i) => {
          const x = i * step + (step - barWidth) / 2;
          const failedH = (b.failed / maxEvents) * (barArea - 8);
          const successH = (b.succeeded / maxEvents) * (barArea - 8);
          const label = format(b.bucket);
          return (
            <g key={b.bucket}>
              <title>{`${label}: ${b.failed} failed, ${b.succeeded} successful, ${b.alerts} alerts`}</title>
              <rect x={i * step} y="0" width={step} height={height} className="activity-hit" />
              <rect
                x={x}
                y={barArea - failedH - successH}
                width={barWidth}
                height={successH}
                className="activity-success"
              />
              <rect
                x={x}
                y={barArea - failedH}
                width={barWidth}
                height={failedH}
                className="activity-failed"
              />
              {b.alerts > 0 && (
                <text
                  x={i * step + step / 2}
                  y={barArea + 18}
                  className="activity-alert"
                  textAnchor="middle"
                >
                  {b.alerts}
                </text>
              )}
              {i % labelEvery === 0 && (
                <text
                  x={i * step + step / 2}
                  y={height - 4}
                  className="activity-label"
                  textAnchor="middle"
                >
                  {label}
                </text>
              )}
            </g>
          );
        })}
      </svg>
      <figcaption className="activity-key">
        <span><i className="key-failed" /> Failed logins</span>
        <span><i className="key-success" /> Successful logins</span>
        <span><b className="key-alert">n</b> Alerts in that {unit === 'hour' ? 'hour' : 'day'}</span>
      </figcaption>
    </figure>
  );
}

export function AlertTable({ alerts, onOpen, columns = 'full' }) {
  const full = columns === 'full';
  return (
    <div className="table-wrap">
      <table className="table">
        <thead>
          <tr>
            {full && <th scope="col">Alert</th>}
            <th scope="col">Threat</th>
            <th scope="col">Account</th>
            <th scope="col">Source IP</th>
            <th scope="col" className="num">Score</th>
            <th scope="col">Risk</th>
            <th scope="col">Status</th>
            {full && <th scope="col">MITRE ATT&amp;CK</th>}
            <th scope="col">Raised</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.alert_id} className={alert.status === 'resolved' ? 'is-resolved' : ''}>
              {full && <td className="mono nowrap">{alertRef(alert)}</td>}
              <td>
                <button type="button" className="row-link" onClick={() => onOpen(alert)}>
                  {ruleName(alert.threat_type)}
                </button>
                {alert.is_early_warning && (
                  <span className="tag" title={HELP.earlyWarning}>Early warning</span>
                )}
              </td>
              <td>{alert.primary_username || '—'}</td>
              <td className="mono">{alert.source_ip || <span title="This rule counts attempts from any IP">Any</span>}</td>
              <td className="num strong">{alert.final_score}</td>
              <td><RiskBadge level={alert.risk_level} /></td>
              <td><StatusBadge alert={alert} /></td>
              {full && (
                <td>
                  {alert.mitre_technique_id ? (
                    <span className="mitre">
                      <span className="mono">{alert.mitre_technique_id}</span>
                      <span className="muted"> {alert.mitre_technique_name}</span>
                    </span>
                  ) : (
                    <span className="muted">None for early warnings</span>
                  )}
                </td>
              )}
              <td className="nowrap">{formatDateTime(alert.created_at)}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

// Alert details, in the original AuthGuard layout: four summary cards, the
// risk modifier breakdown, then explanation, action, MITRE and event context.
export function AlertDialog({ alert, onClose, onStatusChange }) {
  const closeRef = useRef(null);
  const lastFocus = useRef(null);
  const [note, setNote] = useState('');
  const [saving, setSaving] = useState(false);
  const [statusError, setStatusError] = useState('');
  const resolved = alert.status === 'resolved';

  async function setStatus(status) {
    setSaving(true);
    setStatusError('');
    try {
      await onStatusChange(alert.alert_id, status, status === 'resolved' ? note : undefined);
      setNote('');
    } catch {
      setStatusError('The status could not be saved. Check that the monitoring backend is running, then try again.');
    } finally {
      setSaving(false);
    }
  }

  useEffect(() => {
    lastFocus.current = document.activeElement;
    closeRef.current?.focus();
    const previousOverflow = document.body.style.overflow;
    document.body.style.overflow = 'hidden';
    const onKey = (event) => {
      if (event.key === 'Escape') onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => {
      document.body.style.overflow = previousOverflow;
      window.removeEventListener('keydown', onKey);
      lastFocus.current?.focus?.();
    };
  }, [onClose]);

  const modifiers = Array.isArray(alert.modifier_breakdown) ? alert.modifier_breakdown : [];
  const modifierTotal = Number(alert.modifier_total) || 0;
  const raw = (Number(alert.base_score) || 0) + modifierTotal;
  const finalScore = Math.max(0, Math.min(100, Number(alert.final_score) || 0));
  const level = String(alert.risk_level || 'low').toLowerCase();
  const start = formatDateTime(alert.detection_window_start);
  const end = formatDateTime(alert.detection_window_end);

  return (
    <div className="dialog-backdrop" onClick={onClose}>
      <div
        className="dialog"
        role="dialog"
        aria-modal="true"
        aria-labelledby="dialog-title"
        onClick={(event) => event.stopPropagation()}
      >
        <header className="dialog-head">
          <div>
            <p className="dialog-ref mono">{alertRef(alert)}</p>
            <h2 id="dialog-title">{ruleName(alert.threat_type)}</h2>
            <div className="dialog-account">
              <span className="dialog-account-label">Account</span>
              <strong className="dialog-account-name">
                {alert.primary_username || 'Several accounts'}
              </strong>
              <span className="dialog-account-ip">
                {alert.source_ip
                  ? `From ${alert.source_ip}`
                  : 'From any IP address (this rule counts attempts from every network)'}
              </span>
            </div>
            <div className="dialog-tags">
              <StatusBadge alert={alert} />
              {alert.is_early_warning && <span className="tag dialog-tag">Early warning</span>}
            </div>
          </div>
          <button type="button" ref={closeRef} className="button" onClick={onClose}>
            Close
          </button>
        </header>

        <div className="detail-cards">
          <div className={`detail-card detail-score risk-${level}`}>
            <span>Risk score</span>
            <strong>
              {alert.final_score}
              <small>/100</small>
            </strong>
            <div
              className="score-progress"
              role="progressbar"
              aria-label="Risk score"
              aria-valuemin={0}
              aria-valuemax={100}
              aria-valuenow={finalScore}
            >
              <span style={{ width: `${finalScore}%` }} />
            </div>
            <small className="detail-level">{alert.risk_level} severity</small>
          </div>
          <div className="detail-card">
            <span>Base score</span>
            <strong>{alert.base_score}</strong>
          </div>
          <div className="detail-card">
            <span>Modifier total</span>
            <strong>{modifierTotal >= 0 ? '+' : ''}{modifierTotal}</strong>
          </div>
          <div className="detail-card">
            <span>Events detected</span>
            <strong>{alert.event_count ?? '—'}</strong>
          </div>
        </div>

        <div className={`status-panel ${resolved ? 'is-resolved' : ''}`}>
          {resolved ? (
            <>
              <div>
                <p className="status-panel-title">
                  Resolved {formatDateTime(alert.resolved_at)}
                </p>
                <p className="status-panel-text">
                  {alert.resolution_note || 'No note was added.'}
                </p>
                <p className="status-panel-hint">
                  If more events join this threat, the alert reopens automatically.
                </p>
              </div>
              <button type="button" className="button" disabled={saving} onClick={() => setStatus('open')}>
                {saving ? 'Saving' : 'Reopen alert'}
              </button>
            </>
          ) : (
            <>
              <div className="status-panel-form">
                {alert.reopened_at && alert.resolved_at && (
                  <p className="status-panel-title">
                    Reopened {formatDateTime(alert.reopened_at)}. It was resolved on{' '}
                    {formatDateTime(alert.resolved_at)}
                    {alert.resolution_note ? ` with the note: "${alert.resolution_note}"` : ''}.
                  </p>
                )}
                <label htmlFor="resolution-note">Resolution note (optional)</label>
                <textarea
                  id="resolution-note"
                  rows="2"
                  maxLength={1000}
                  placeholder="For example: confirmed with the user, password was mistyped"
                  value={note}
                  onChange={(e) => setNote(e.target.value)}
                />
              </div>
              <button type="button" className="button button-primary" disabled={saving} onClick={() => setStatus('resolved')}>
                {saving ? 'Saving' : 'Mark as resolved'}
              </button>
            </>
          )}
          {statusError && <p className="status-panel-error" role="alert">{statusError}</p>}
        </div>

        <div className="dialog-body">
          <section>
            <h3>Risk modifier breakdown</h3>
            {modifiers.length > 0 ? (
              <div className="modifier-list">
                {modifiers.map((m) => (
                  <div className="modifier-row" key={m.modifier_code}>
                    <div>
                      <strong>{m.description}</strong>
                      <small className="mono">{m.modifier_code}</small>
                    </div>
                    <span className="modifier-weight">+{m.weight}</span>
                  </div>
                ))}
                <div className="modifier-row modifier-total">
                  <strong>Total modifier contribution</strong>
                  <span className="modifier-weight">+{modifierTotal}</span>
                </div>
              </div>
            ) : (
              <p>No risk modifiers were recorded for this alert.</p>
            )}
            {raw > 100 && (
              <p className="dialog-note">
                Base {alert.base_score} + {modifierTotal} = {raw}, capped at 100.
              </p>
            )}
          </section>

          <section>
            <h3>Alert explanation</h3>
            <p>{alert.explanation || 'No explanation is available.'}</p>
          </section>

          <section>
            <h3>Recommended action</h3>
            <p>{alert.recommended_action || 'No recommended action is available.'}</p>
          </section>

          <section>
            <h3>MITRE ATT&amp;CK reference</h3>
            {alert.mitre_technique_id ? (
              <>
                <p>
                  <strong className="mono">{alert.mitre_technique_id}</strong>
                  {' — '}
                  {alert.mitre_technique_name}
                </p>
                <p className="dialog-note">
                  Potential technique association based on the detected behaviour. This
                  mapping provides investigative context; it does not independently
                  confirm that an attack or account compromise occurred.
                </p>
              </>
            ) : (
              <p className="dialog-note">
                Early warning. No specific MITRE ATT&amp;CK technique is assigned to this
                detection rule.
              </p>
            )}
          </section>

          <section>
            <h3>Event context</h3>
            <dl className="details">
              <div><dt>Username</dt><dd>{alert.primary_username || '—'}</dd></div>
              <div><dt>Source IP</dt><dd className="mono">{alert.source_ip || 'Any (several IPs possible)'}</dd></div>
              <div><dt>Event count</dt><dd>{alert.event_count ?? '—'}</dd></div>
              <div>
                <dt>Activity</dt>
                <dd>{start === end || end === '—' ? start : `${start} to ${end}`}</dd>
              </div>
              <div><dt>Alert raised</dt><dd>{formatDateTime(alert.created_at)}</dd></div>
            </dl>
          </section>
        </div>
      </div>
    </div>
  );
}
