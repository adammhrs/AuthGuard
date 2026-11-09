import { useEffect, useRef, useState } from 'react';
import {
  RISK_LEVELS,
  alertRef,
  formatDateTime,
  riskLevelFor,
  ruleName,
} from './lib.js';

export function RiskBadge({ level }) {
  const key = String(level || 'low').toLowerCase();
  return <span className={`risk-badge risk-${key}`}>{level || '—'}</span>;
}

// The score drawn as base + context on a 0–100 scale, with tick marks at the
// level boundaries (25, 50, 75). This is the hybrid model in one line.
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
        {[25, 50, 75].map((tick) => (
          <span key={tick} className="score-bar-tick" style={{ left: `${tick}%` }} />
        ))}
      </div>
    </div>
  );
}

export function Figures({ items, label }) {
  return (
    <dl className="figures" aria-label={label}>
      {items.map((item) => (
        <div
          className={`figure ${item.tone ? `figure-${item.tone}` : ''}`}
          key={item.label}
        >
          <dt>{item.label}</dt>
          <dd>{item.value ?? '—'}</dd>
          {item.note && <p className="figure-note">{item.note}</p>}
        </div>
      ))}
    </dl>
  );
}

export function Section({ title, description, actions, children, className = '' }) {
  return (
    <section className={`section ${className}`}>
      {(title || actions) && (
        <header className="section-head">
          <div>
            {title && <h2>{title}</h2>}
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

export function RiskLevels({ distribution }) {
  const total = RISK_LEVELS.reduce((n, l) => n + (distribution?.[l.key] ?? 0), 0);

  return (
    <div className="risk-levels">
      <div className="risk-stack" aria-hidden="true">
        {total > 0 &&
          RISK_LEVELS.map((level) => {
            const value = distribution?.[level.key] ?? 0;
            return value > 0 ? (
              <span
                key={level.key}
                className={`risk-stack-part risk-${level.key}`}
                style={{ flexGrow: value }}
              />
            ) : null;
          })}
      </div>
      <ul className="level-list">
        {RISK_LEVELS.map((level) => {
          const value = distribution?.[level.key] ?? 0;
          const share = total ? Math.round((value / total) * 100) : 0;
          return (
            <li key={level.key}>
              <span className={`level-swatch risk-${level.key}`} />
              <span className="level-name">{level.label}</span>
              <span className="level-count">{value}</span>
              <span className="level-share">{total ? `${share}%` : ''}</span>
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
            <span className="rule-counts-name">{rule.name}</span>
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
            {full && <th scope="col">MITRE ATT&amp;CK</th>}
            <th scope="col">Raised</th>
          </tr>
        </thead>
        <tbody>
          {alerts.map((alert) => (
            <tr key={alert.alert_id}>
              {full && <td className="mono">{alertRef(alert)}</td>}
              <td>
                <button type="button" className="row-link" onClick={() => onOpen(alert)}>
                  {ruleName(alert.threat_type)}
                </button>
                {alert.is_early_warning && <span className="tag">Early warning</span>}
              </td>
              <td>{alert.primary_username || '—'}</td>
              <td className="mono">{alert.source_ip || <span title="This rule counts attempts from any IP">Any</span>}</td>
              <td className="num strong">{alert.final_score}</td>
              <td><RiskBadge level={alert.risk_level} /></td>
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

export function AlertDialog({ alert, onClose }) {
  const closeRef = useRef(null);
  const lastFocus = useRef(null);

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
  const raw = Number(alert.base_score) + Number(alert.modifier_total || 0);
  const capped = raw > 100;
  const sameWindow =
    alert.detection_window_start &&
    alert.detection_window_end &&
    alert.detection_window_start === alert.detection_window_end;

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
            <p className="dialog-sub">
              {alert.primary_username ? `Account ${alert.primary_username}` : 'Multiple accounts'}
              {alert.source_ip ? `, from ${alert.source_ip}` : ''}
              {alert.is_early_warning ? '. Early warning.' : '.'}
            </p>
          </div>
          <button type="button" ref={closeRef} className="button" onClick={onClose}>
            Close
          </button>
        </header>

        <div className="score-anatomy">
          <div className={`score-final risk-${String(alert.risk_level).toLowerCase()}`}>
            <span className="score-final-number">{alert.final_score}</span>
            <span className="score-final-of">/100</span>
            <RiskBadge level={alert.risk_level} />
          </div>
          <ScoreBar
            base={alert.base_score}
            modifiers={alert.modifier_total}
            final={alert.final_score}
            size="large"
          />
          <table className="score-sum">
            <tbody>
              <tr>
                <th scope="row">Base score for {ruleName(alert.threat_type)}</th>
                <td className="num">{alert.base_score}</td>
              </tr>
              {modifiers.map((m) => (
                <tr key={m.modifier_code}>
                  <th scope="row">{m.description}</th>
                  <td className="num">+{m.weight}</td>
                </tr>
              ))}
              {modifiers.length === 0 && (
                <tr>
                  <th scope="row" className="muted">No contextual modifiers applied</th>
                  <td className="num">+0</td>
                </tr>
              )}
              <tr className="score-sum-total">
                <th scope="row">{capped ? `Total ${raw}, capped at 100` : 'Final score'}</th>
                <td className="num">{alert.final_score}</td>
              </tr>
            </tbody>
          </table>
        </div>

        <div className="dialog-body">
          <section>
            <h3>What happened</h3>
            <p>{alert.explanation || 'No explanation is available.'}</p>
          </section>
          <section>
            <h3>Recommended action</h3>
            <p>{alert.recommended_action || 'No recommended action is available.'}</p>
          </section>
          <section>
            <h3>MITRE ATT&amp;CK</h3>
            {alert.mitre_technique_id ? (
              <p>
                <span className="mono">{alert.mitre_technique_id}</span>{' '}
                {alert.mitre_technique_name}. This suggests a likely technique. It
                does not by itself confirm an attack or a compromised account.
              </p>
            ) : (
              <p>No technique is assigned. Failed Login Burst is an early warning.</p>
            )}
          </section>
          <section>
            <h3>Details</h3>
            <dl className="details">
              <div><dt>Events in threat</dt><dd>{alert.event_count ?? '—'}</dd></div>
              <div>
                <dt>Activity</dt>
                <dd>
                  {formatDateTime(alert.detection_window_start)}
                  {!sameWindow && alert.detection_window_end
                    ? ` to ${formatDateTime(alert.detection_window_end)}`
                    : ''}
                </dd>
              </div>
              <div><dt>Alert raised</dt><dd>{formatDateTime(alert.created_at)}</dd></div>
            </dl>
          </section>
        </div>
      </div>
    </div>
  );
}
