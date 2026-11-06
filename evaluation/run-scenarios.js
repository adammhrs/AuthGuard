#!/usr/bin/env node
/*
 * AuthGuard controlled evaluation runner.
 *
 * Runs INSIDE the backend container (it reuses that container's Node, the
 * `pg` library and the DB_* / EVENT_INGEST_API_KEY environment):
 *
 *   docker exec monitoring-platform-backend node /tmp/evaluation/run-scenarios.js --label run1
 *
 * What it does:
 *   1. Refuses to run unless the backend's database is authguard_eval and it is empty.
 *   2. Posts every scenario event through the real ingestion API (POST /api/events),
 *      in chronological order within each scenario.
 *   3. Reads back the threats, alerts and applied modifiers from the database.
 *   4. Compares actual outcomes with the expected outcomes in scenarios.json.
 *   5. Runs integrity checks and writes results files to /tmp/evaluation/results/.
 *
 * Options:
 *   --label <name>       Name used in output file names (default: run).
 *   --compare <label>    Compare this run's results with an earlier run's results file.
 *   --allow-nonempty     Skip the empty-database check (NOT for official runs).
 *
 * The output files contain no UUIDs, alert numbers or creation times, so two
 * runs on freshly reset databases should produce identical results files.
 */

'use strict';

const fs = require('node:fs');
const path = require('node:path');
const { createRequire } = require('node:module');

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------
const REQUIRED_DB = 'authguard_eval';
const API_URL = process.env.EVAL_API_URL || `http://localhost:${process.env.PORT || 5000}/api/events`;
const HERE = __dirname;
const RESULTS_DIR = path.join(HERE, 'results');
const SCENARIO_FILE = path.join(HERE, 'scenarios.json');

const args = process.argv.slice(2);
function argValue(name, fallback) {
  const i = args.indexOf(name);
  return i >= 0 && args[i + 1] ? args[i + 1] : fallback;
}
const LABEL = argValue('--label', 'run').replace(/[^A-Za-z0-9_-]/g, '_');
const COMPARE_LABEL = argValue('--compare', null);
const ALLOW_NONEMPTY = args.includes('--allow-nonempty');

// `pg` lives in the backend application's node_modules. docker exec starts in
// the image's working directory, so resolve modules from there.
function loadPg() {
  const candidates = [process.cwd(), '/app', '/usr/src/app', '/home/node/app'];
  for (const dir of candidates) {
    try {
      return createRequire(path.join(dir, 'package.json'))('pg');
    } catch (_) { /* try next */ }
  }
  throw new Error('Could not load the "pg" module. Run this script with docker exec from the backend container.');
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------
function fail(message) {
  console.error(`\n[evaluation] STOPPED: ${message}\n`);
  process.exit(1);
}

function csvCell(value) {
  const text = value === null || value === undefined ? '' : String(value);
  return /[",\n]/.test(text) ? `"${text.replace(/"/g, '""')}"` : text;
}

function toCsv(rows, columns) {
  return [columns.join(','), ...rows.map((r) => columns.map((c) => csvCell(r[c])).join(','))].join('\n') + '\n';
}

function scenarioKey(id) {
  return id.toLowerCase().replace(/[^a-z0-9]/g, '');
}

function describeThreat(t) {
  const mods = t.modifiers.length ? t.modifiers.join('+') : 'none';
  const extra = t.event_count !== undefined ? ` [${t.event_count} events]` : '';
  return `${t.threat_type} ${t.final_score} ${t.risk_level} (${mods})${extra}`;
}

// ---------------------------------------------------------------------------
// Load and validate scenarios
// ---------------------------------------------------------------------------
function loadScenarios() {
  const doc = JSON.parse(fs.readFileSync(SCENARIO_FILE, 'utf8'));
  const offset = doc.timezone_offset || '+08:00';
  const seenIds = new Set();
  const seenIdentities = new Map();

  for (const s of doc.scenarios) {
    if (seenIds.has(s.id)) fail(`Duplicate scenario id ${s.id}`);
    seenIds.add(s.id);
    const key = scenarioKey(s.id);
    let previous = null;

    s.resolvedEvents = s.events.map((e, index) => {
      const ev = {
        timestamp: `${s.date}T${e.at}${offset}`,
        event_type: e.type,
        login_status: e.type === 'password_reset' ? null : e.status,
        username: e.user || s.defaults.user,
        user_role: e.role || s.defaults.role,
        source_ip: e.ip || s.defaults.ip,
        device_id: e.device || s.defaults.device
      };
      if (!ev.username.startsWith(`eval_${key}_`)) {
        fail(`${s.id} event ${index + 1}: username "${ev.username}" must start with "eval_${key}_"`);
      }
      const t = Date.parse(ev.timestamp);
      if (Number.isNaN(t)) fail(`${s.id} event ${index + 1}: invalid timestamp ${ev.timestamp}`);
      if (previous !== null && t < previous) fail(`${s.id}: events are not in chronological order`);
      previous = t;
      // Scenarios must not share usernames or IPs, so they cannot affect each other.
      for (const identity of [`user:${ev.username}`, `ip:${ev.source_ip}`]) {
        const owner = seenIdentities.get(identity);
        if (owner && owner !== s.id) fail(`${identity} is used by both ${owner} and ${s.id}`);
        seenIdentities.set(identity, s.id);
      }
      return ev;
    });
  }
  return doc.scenarios;
}

// ---------------------------------------------------------------------------
// Main
// ---------------------------------------------------------------------------
async function main() {
  const dbName = process.env.DB_NAME;
  const apiKey = process.env.EVENT_INGEST_API_KEY;

  console.log(`[evaluation] Backend database: ${dbName}`);
  if (dbName !== REQUIRED_DB) {
    fail(`the backend is connected to "${dbName}". Switch to evaluation mode first (DB_NAME must be ${REQUIRED_DB}).`);
  }
  if (!apiKey) fail('EVENT_INGEST_API_KEY is not set in this container.');

  const scenarios = loadScenarios();
  const totalEvents = scenarios.reduce((n, s) => n + s.resolvedEvents.length, 0);
  console.log(`[evaluation] Loaded ${scenarios.length} scenarios, ${totalEvents} events.`);

  const { Pool } = loadPg();
  const pool = new Pool({
    host: process.env.DB_HOST,
    port: process.env.DB_PORT,
    database: dbName,
    user: process.env.DB_USER,
    password: process.env.DB_PASSWORD
  });

  try {
    // Double-check through the connection itself, not only the environment.
    const current = (await pool.query('SELECT current_database() AS db')).rows[0].db;
    if (current !== REQUIRED_DB) fail(`connected to "${current}", expected ${REQUIRED_DB}.`);

    const before = (await pool.query(
      `SELECT (SELECT count(*) FROM authentication_events)::int AS events,
              (SELECT count(*) FROM detected_threats)::int AS threats,
              (SELECT count(*) FROM alerts)::int AS alerts`
    )).rows[0];
    if (!ALLOW_NONEMPTY && (before.events || before.threats || before.alerts)) {
      fail(`${REQUIRED_DB} is not empty (${before.events} events, ${before.threats} threats, ${before.alerts} alerts). Run reset-eval-db.ps1 first.`);
    }

    // -----------------------------------------------------------------------
    // 1. Send events through the real API
    // -----------------------------------------------------------------------
    const ingestion = [];
    const startedAt = Date.now();
    for (const s of scenarios) {
      for (const ev of s.resolvedEvents) {
        const t0 = process.hrtime.bigint();
        const response = await fetch(API_URL, {
          method: 'POST',
          headers: { 'Content-Type': 'application/json', 'X-API-Key': apiKey },
          body: JSON.stringify(ev)
        });
        const ms = Number(process.hrtime.bigint() - t0) / 1e6;
        const body = await response.json().catch(() => ({}));
        const scoringErrors = (body.detections || []).filter((d) => d.scoring_error).length;
        ingestion.push({ scenario: s.id, status: response.status, ms, scoringErrors });
        if (response.status !== 201) {
          console.error(`[evaluation] ${s.id}: event rejected with HTTP ${response.status}: ${JSON.stringify(body)}`);
        }
      }
    }
    const elapsedMs = Date.now() - startedAt;
    const rejected = ingestion.filter((r) => r.status !== 201).length;
    console.log(`[evaluation] Sent ${ingestion.length} events in ${(elapsedMs / 1000).toFixed(1)} s (${rejected} rejected).`);

    // Scoring is synchronous, but if any alert is missing give the reconciliation
    // service time to recover it (it runs every 60 seconds).
    const orphanSql = `SELECT count(*)::int AS n FROM detected_threats t
                        WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.threat_id = t.threat_id)`;
    let orphans = (await pool.query(orphanSql)).rows[0].n;
    for (let waited = 0; orphans > 0 && waited < 150; waited += 5) {
      if (waited === 0) console.log(`[evaluation] ${orphans} threat(s) without an alert; waiting for reconciliation...`);
      await new Promise((r) => setTimeout(r, 5000));
      orphans = (await pool.query(orphanSql)).rows[0].n;
    }

    // -----------------------------------------------------------------------
    // 2. Read back actual outcomes
    // -----------------------------------------------------------------------
    const threatRows = (await pool.query(`
      SELECT t.threat_type,
             t.event_count,
             EXTRACT(EPOCH FROM (t.detection_window_end - t.detection_window_start))::int AS window_seconds,
             to_char(t.detection_window_start AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS window_start,
             to_char(t.detection_window_end AT TIME ZONE 'Asia/Kuala_Lumpur', 'YYYY-MM-DD HH24:MI:SS') AS window_end,
             a.base_score, a.modifier_total, a.final_score, a.risk_level,
             a.is_early_warning, a.mitre_technique_id,
             COALESCE((SELECT string_agg(am.modifier_code, '+' ORDER BY am.modifier_code)
                         FROM alert_modifiers am WHERE am.alert_id = a.alert_id), '') AS modifiers,
             (SELECT count(*)::int FROM threat_events te WHERE te.threat_id = t.threat_id) AS linked_events,
             (SELECT min(substring(ae.username FROM '^eval_([a-z0-9]+)_'))
                FROM threat_events te JOIN authentication_events ae ON ae.event_id = te.event_id
               WHERE te.threat_id = t.threat_id) AS scenario_key
        FROM detected_threats t
        LEFT JOIN alerts a ON a.threat_id = t.threat_id
       ORDER BY t.threat_type, t.detection_window_start`)).rows;

    const byScenario = new Map();
    for (const row of threatRows) {
      const list = byScenario.get(row.scenario_key) || [];
      list.push({
        threat_type: row.threat_type,
        event_count: row.event_count,
        window_seconds: row.window_seconds,
        window_start: row.window_start,
        window_end: row.window_end,
        base_score: row.base_score,
        modifier_total: row.modifier_total,
        final_score: row.final_score,
        risk_level: row.risk_level,
        is_early_warning: row.is_early_warning,
        mitre_technique_id: row.mitre_technique_id,
        modifiers: row.modifiers ? row.modifiers.split('+') : []
      });
      byScenario.set(row.scenario_key, list);
    }

    // -----------------------------------------------------------------------
    // 3. Compare expected with actual
    // -----------------------------------------------------------------------
    const results = [];
    const threatDetails = [];
    const knownKeys = new Set(scenarios.map((s) => scenarioKey(s.id)));

    for (const s of scenarios) {
      const key = scenarioKey(s.id);
      const expected = [...s.expected].sort((a, b) => a.threat_type.localeCompare(b.threat_type));
      const actual = [...(byScenario.get(key) || [])].sort((a, b) => a.threat_type.localeCompare(b.threat_type));
      const problems = [];

      if (expected.length !== actual.length) {
        problems.push(`expected ${expected.length} threat(s), got ${actual.length}`);
      } else {
        expected.forEach((e, i) => {
          const a = actual[i];
          if (e.threat_type !== a.threat_type) problems.push(`type ${a.threat_type} != ${e.threat_type}`);
          if (e.final_score !== a.final_score) problems.push(`${e.threat_type} score ${a.final_score} != ${e.final_score}`);
          if (e.risk_level !== a.risk_level) problems.push(`${e.threat_type} level ${a.risk_level} != ${e.risk_level}`);
          if (e.modifiers.join('+') !== a.modifiers.join('+')) {
            problems.push(`${e.threat_type} modifiers [${a.modifiers}] != [${e.modifiers}]`);
          }
          if (e.event_count !== undefined && e.event_count !== a.event_count) {
            problems.push(`${e.threat_type} events ${a.event_count} != ${e.event_count}`);
          }
          if (e.window_seconds !== undefined && e.window_seconds !== a.window_seconds) {
            problems.push(`${e.threat_type} window ${a.window_seconds}s != ${e.window_seconds}s`);
          }
        });
      }

      const sent = ingestion.filter((r) => r.scenario === s.id);
      const rejectedHere = sent.filter((r) => r.status !== 201).length;
      if (rejectedHere) problems.push(`${rejectedHere} event(s) rejected by the API`);

      results.push({
        scenario_id: s.id,
        category: s.category,
        description: s.description,
        events_sent: sent.length,
        expected_detection: expected.length ? expected.map((t) => t.threat_type).join(' + ') : 'none',
        actual_detection: actual.length ? actual.map((t) => t.threat_type).join(' + ') : 'none',
        expected_score: expected.map((t) => t.final_score).join(' + '),
        actual_score: actual.map((t) => t.final_score).join(' + '),
        expected_level: expected.map((t) => t.risk_level).join(' + '),
        actual_level: actual.map((t) => t.risk_level).join(' + '),
        expected_modifiers: expected.map((t) => t.modifiers.join('+') || 'none').join(' | '),
        actual_modifiers: actual.map((t) => t.modifiers.join('+') || 'none').join(' | '),
        result: problems.length ? 'FAIL' : 'PASS',
        notes: problems.join('; ')
      });

      for (const a of actual) {
        threatDetails.push({ scenario_id: s.id, ...a, modifiers: a.modifiers.join('+') || 'none' });
      }
    }

    const strays = [...byScenario.keys()].filter((k) => !knownKeys.has(k));

    // -----------------------------------------------------------------------
    // 4. Integrity checks over the whole evaluation database
    // -----------------------------------------------------------------------
    const integrity = (await pool.query(`
      SELECT
        (SELECT count(*)::int FROM authentication_events) AS events,
        (SELECT count(*)::int FROM detected_threats) AS threats,
        (SELECT count(*)::int FROM threat_events) AS threat_event_links,
        (SELECT count(*)::int FROM alerts) AS alerts,
        (SELECT count(*)::int FROM alert_modifiers) AS alert_modifiers,
        (SELECT count(*)::int FROM detected_threats t
          WHERE NOT EXISTS (SELECT 1 FROM alerts a WHERE a.threat_id = t.threat_id)) AS threats_without_alert,
        (SELECT count(*)::int FROM (SELECT threat_id FROM alerts GROUP BY threat_id HAVING count(*) > 1) d) AS duplicate_alerts,
        (SELECT count(*)::int FROM detected_threats t
          WHERE t.event_count <> (SELECT count(*) FROM threat_events te WHERE te.threat_id = t.threat_id)) AS event_count_mismatches,
        (SELECT count(*)::int FROM alerts a
          WHERE a.modifier_total <> COALESCE((SELECT sum(rm.weight) FROM alert_modifiers am
                 JOIN risk_modifiers rm ON rm.modifier_code = am.modifier_code WHERE am.alert_id = a.alert_id), 0)) AS modifier_total_mismatches,
        (SELECT count(*)::int FROM alerts a
          WHERE a.final_score <> LEAST(100, a.base_score + a.modifier_total)) AS final_score_mismatches,
        (SELECT count(*)::int FROM alerts a
          WHERE a.risk_level <> CASE WHEN a.final_score >= 75 THEN 'Critical'
                                     WHEN a.final_score >= 50 THEN 'High'
                                     WHEN a.final_score >= 25 THEN 'Medium' ELSE 'Low' END) AS risk_level_mismatches,
        (SELECT count(*)::int FROM alerts a JOIN detected_threats t ON t.threat_id = a.threat_id
          WHERE a.is_early_warning <> (t.threat_type = 'failed_login_burst')) AS early_warning_mismatches,
        (SELECT count(*)::int FROM alert_modifiers am JOIN alerts a ON a.alert_id = am.alert_id
          JOIN detected_threats t ON t.threat_id = a.threat_id
          WHERE t.threat_type = 'suspicious_privileged_login'
            AND am.modifier_code IN ('privileged_account', 'unknown_device')) AS spl_intrinsic_modifier_violations,
        (SELECT count(*)::int FROM authentication_events WHERE username NOT LIKE 'eval\\_%') AS non_scenario_events`)).rows[0];

    const integrityChecks = [
      ['Threats without an alert', integrity.threats_without_alert, 0],
      ['Threats with more than one alert', integrity.duplicate_alerts, 0],
      ['Stored event_count differs from linked events', integrity.event_count_mismatches, 0],
      ['Modifier total differs from applied modifier weights', integrity.modifier_total_mismatches, 0],
      ['Final score differs from min(100, base + modifiers)', integrity.final_score_mismatches, 0],
      ['Risk level differs from score thresholds', integrity.risk_level_mismatches, 0],
      ['Early-warning flag inconsistent with threat type', integrity.early_warning_mismatches, 0],
      ['SPL alerts carrying privileged_account/unknown_device', integrity.spl_intrinsic_modifier_violations, 0],
      ['Events not belonging to a scenario', integrity.non_scenario_events, 0],
      ['Threats not attributable to a scenario', strays.length, 0],
      ['Events rejected by the API', rejected, 0],
      ['Events with a scoring error in the API response', ingestion.reduce((n, r) => n + r.scoringErrors, 0), 0]
    ];

    // -----------------------------------------------------------------------
    // 5. Write outputs
    // -----------------------------------------------------------------------
    fs.mkdirSync(RESULTS_DIR, { recursive: true });
    const resultsFile = path.join(RESULTS_DIR, `results_${LABEL}.csv`);
    const threatsFile = path.join(RESULTS_DIR, `threats_${LABEL}.csv`);
    const summaryFile = path.join(RESULTS_DIR, `summary_${LABEL}.txt`);

    fs.writeFileSync(resultsFile, toCsv(results, [
      'scenario_id', 'category', 'description', 'events_sent',
      'expected_detection', 'actual_detection', 'expected_score', 'actual_score',
      'expected_level', 'actual_level', 'expected_modifiers', 'actual_modifiers', 'result', 'notes'
    ]));
    fs.writeFileSync(threatsFile, toCsv(threatDetails, [
      'scenario_id', 'threat_type', 'event_count', 'window_start', 'window_end', 'window_seconds',
      'base_score', 'modifier_total', 'final_score', 'risk_level', 'is_early_warning',
      'mitre_technique_id', 'modifiers'
    ]));

    const passed = results.filter((r) => r.result === 'PASS').length;
    const byCategory = {};
    for (const r of results) {
      byCategory[r.category] = byCategory[r.category] || { pass: 0, total: 0 };
      byCategory[r.category].total += 1;
      if (r.result === 'PASS') byCategory[r.category].pass += 1;
    }
    const levels = {};
    for (const t of threatDetails) levels[t.risk_level] = (levels[t.risk_level] || 0) + 1;
    const timings = ingestion.map((r) => r.ms).sort((a, b) => a - b);
    const pct = (p) => timings[Math.min(timings.length - 1, Math.floor(p * timings.length))].toFixed(1);

    const lines = [];
    lines.push(`AuthGuard controlled evaluation - run "${LABEL}"`);
    lines.push(`Database: ${current}`);
    lines.push(`Scenarios: ${scenarios.length}   Events sent: ${ingestion.length}`);
    lines.push('');
    lines.push(`Scenario results: ${passed}/${results.length} passed`);
    for (const [cat, v] of Object.entries(byCategory)) lines.push(`  ${cat.padEnd(11)} ${v.pass}/${v.total}`);
    lines.push('');
    lines.push('Database totals after the run:');
    lines.push(`  events ${integrity.events}, threats ${integrity.threats}, threat-event links ${integrity.threat_event_links}, alerts ${integrity.alerts}, alert modifiers ${integrity.alert_modifiers}`);
    lines.push(`  alerts by level: ${['Critical', 'High', 'Medium', 'Low'].map((l) => `${l} ${levels[l] || 0}`).join(', ')}`);
    lines.push('');
    lines.push('Integrity checks (expected 0):');
    let integrityFailures = 0;
    for (const [name, value, want] of integrityChecks) {
      const ok = value === want;
      if (!ok) integrityFailures += 1;
      lines.push(`  [${ok ? 'PASS' : 'FAIL'}] ${name}: ${value}`);
    }
    lines.push('');
    lines.push('Ingestion round-trip per event (informal; includes detection and scoring):');
    lines.push(`  median ${pct(0.5)} ms, 95th percentile ${pct(0.95)} ms, max ${timings[timings.length - 1].toFixed(1)} ms`);

    if (COMPARE_LABEL) {
      const otherFile = path.join(RESULTS_DIR, `results_${COMPARE_LABEL}.csv`);
      const otherThreats = path.join(RESULTS_DIR, `threats_${COMPARE_LABEL}.csv`);
      lines.push('');
      if (!fs.existsSync(otherFile) || !fs.existsSync(otherThreats)) {
        lines.push(`Reproducibility: cannot compare, results for "${COMPARE_LABEL}" not found in ${RESULTS_DIR}`);
      } else {
        const same = fs.readFileSync(otherFile, 'utf8') === fs.readFileSync(resultsFile, 'utf8') &&
                     fs.readFileSync(otherThreats, 'utf8') === fs.readFileSync(threatsFile, 'utf8');
        lines.push(`Reproducibility vs "${COMPARE_LABEL}": ${same ? 'IDENTICAL results and threat details' : 'DIFFERENT - inspect both files'}`);
      }
    }

    const failedScenarios = results.filter((r) => r.result === 'FAIL');
    if (failedScenarios.length) {
      lines.push('');
      lines.push('Failed scenarios:');
      for (const r of failedScenarios) lines.push(`  ${r.scenario_id}: ${r.notes}`);
    }

    fs.writeFileSync(summaryFile, lines.join('\n') + '\n');
    console.log('\n' + lines.join('\n'));
    console.log(`\n[evaluation] Files written to ${RESULTS_DIR}:`);
    console.log(`  ${path.basename(resultsFile)}, ${path.basename(threatsFile)}, ${path.basename(summaryFile)}`);

    process.exitCode = failedScenarios.length || integrityFailures ? 2 : 0;
  } finally {
    await pool.end();
  }
}

main().catch((error) => {
  console.error('[evaluation] Unexpected error:', error);
  process.exit(1);
});
