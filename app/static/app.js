/* NIGHTFALL dashboard application (vanilla JS single-page app). */
'use strict';

/* ------------------------------------------------------------------ state */
let META = null;
let pollTimers = [];
let currentRoute = { view: 'dashboard', id: null };
let filters = { outcome: '', detected: '', username: '' };
let attemptLimit = 100;
let nfRedraw = null;
let dictRedraw = null;
let telemetryLevel = '';
let telemetryRedraw = null;
let reportCache = {};

const PAGE_TITLES = {
  dashboard: 'Dashboard',
  assessments: 'Assessments',
  assessment: 'Assessment detail',
  lab: 'Lab target',
  accounts: 'Synthetic accounts',
  dictionaries: 'Dictionaries',
  telemetry: 'Telemetry',
};

const OUTCOME_META = {
  success: { label: 'Valid password', color: '#ff4d6d' },
  mfa_required: { label: 'MFA required', color: '#fbbf24' },
  invalid_credentials: { label: 'Invalid credentials', color: '#4f8ff7' },
  locked: { label: 'Account locked', color: '#fb923c' },
  rate_limited: { label: 'Rate limited', color: '#a78bfa' },
  blocked: { label: 'Blocked by gateway', color: '#2dd4bf' },
};
const OUTCOME_ORDER = ['success', 'mfa_required', 'invalid_credentials', 'locked', 'rate_limited', 'blocked'];

const SEV_META = {
  critical: { label: 'Critical', color: '#ff4d6d' },
  high: { label: 'High', color: '#fb923c' },
  medium: { label: 'Medium', color: '#fbbf24' },
  low: { label: 'Low', color: '#4f8ff7' },
  info: { label: 'Info', color: '#7b8ba8' },
};
const SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];

const STATUS_LABEL = {
  running: 'Running', paused: 'Paused', completed: 'Completed', stopped: 'Stopped', draft: 'Draft', failed: 'Failed',
};

const ICONS = {
  plus: '<path d="M12 5v14M5 12h14"/>',
  play: '<path d="M7 4.5l12 7.5-12 7.5z" fill="currentColor" stroke="none"/>',
  pause: '<rect x="6" y="4.5" width="4" height="15" rx="1" fill="currentColor" stroke="none"/><rect x="14" y="4.5" width="4" height="15" rx="1" fill="currentColor" stroke="none"/>',
  stop: '<rect x="6" y="6" width="12" height="12" rx="2" fill="currentColor" stroke="none"/>',
  file: '<path d="M6 3h8l4 4v14H6z"/><path d="M14 3v4h4"/><path d="M9 12h6M9 16h6"/>',
  download: '<path d="M12 4v11m0 0l-4-4m4 4l4-4M5 20h14"/>',
};

const LAB_PRESETS = {
  hardened: {
    waf_enabled: true, waf_block_duration_seconds: 300, detection_sensitivity: 3,
    rate_limit_max_attempts: 5, rate_limit_window_seconds: 60,
    lockout_threshold: 5, lockout_duration_seconds: 900,
    enumeration_leak: false, mfa_enforced: true,
    base_latency_ms: 8, timing_leak_ms: 0, success_latency_ms: 24,
    session_cookie_secure: true, session_cookie_httponly: true, session_cookie_samesite: 'Lax',
    session_token_bytes: 32, session_rotation: true, session_lifetime_minutes: 120,
    password_min_length: 12, password_require_complexity: true, password_breach_check: true,
  },
};

const LAB_FIELDS = [
  {
    group: 'Gateway, throttling and lockout',
    fields: [
      { k: 'waf_enabled', label: 'Security gateway blocking', type: 'bool', help: 'Reject requests from a source while a burst block is active (HTTP 403).' },
      { k: 'waf_block_duration_seconds', label: 'Gateway block duration (s)', type: 'num', min: 1 },
      { k: 'detection_sensitivity', label: 'Anomaly detection sensitivity', type: 'select', options: [['0', 'Off'], ['1', 'Low'], ['2', 'Medium'], ['3', 'High']], help: 'Controls the thresholds for burst, spray, stuffing, dictionary and enumeration rules.' },
      { k: 'rate_limit_max_attempts', label: 'Rate limit: attempts per window', type: 'num', min: 1 },
      { k: 'rate_limit_window_seconds', label: 'Rate limit: window (s)', type: 'num', min: 1 },
      { k: 'lockout_threshold', label: 'Lockout after N failed attempts', type: 'num', min: 1 },
      { k: 'lockout_duration_seconds', label: 'Lockout duration (s)', type: 'num', min: 1 },
    ],
  },
  {
    group: 'Authentication behaviour',
    fields: [
      { k: 'enumeration_leak', label: 'Leak account existence', type: 'bool', help: 'Distinct error messages and extra latency for existing usernames.' },
      { k: 'mfa_enforced', label: 'Enforce MFA for enrolled accounts', type: 'bool', help: 'When off, a valid password issues a session even if MFA is enrolled.' },
      { k: 'base_latency_ms', label: 'Base response latency (ms)', type: 'num', min: 0, step: '0.5' },
      { k: 'timing_leak_ms', label: 'Extra latency for existing usernames (ms)', type: 'num', min: 0, step: '0.5' },
      { k: 'success_latency_ms', label: 'Extra latency for valid passwords (ms)', type: 'num', min: 0, step: '0.5' },
    ],
  },
  {
    group: 'Session security',
    fields: [
      { k: 'session_cookie_secure', label: 'Cookie flag: Secure', type: 'bool' },
      { k: 'session_cookie_httponly', label: 'Cookie flag: HttpOnly', type: 'bool' },
      { k: 'session_cookie_samesite', label: 'Cookie attribute: SameSite', type: 'select', options: [['None', 'None'], ['Lax', 'Lax'], ['Strict', 'Strict']] },
      { k: 'session_token_bytes', label: 'Session token length (bytes)', type: 'num', min: 4, max: 64 },
      { k: 'session_rotation', label: 'Rotate token at login', type: 'bool' },
      { k: 'session_lifetime_minutes', label: 'Session lifetime (minutes)', type: 'num', min: 1 },
    ],
  },
  {
    group: 'Password policy',
    fields: [
      { k: 'password_min_length', label: 'Minimum password length', type: 'num', min: 1, max: 128 },
      { k: 'password_require_complexity', label: 'Require upper, lower, digit and symbol', type: 'bool' },
      { k: 'password_breach_check', label: 'Screen passwords against breach corpora', type: 'bool' },
    ],
  },
];

/* ------------------------------------------------------------------ utilities */
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));

function esc(value) {
  return String(value === null || value === undefined ? '' : value).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

async function api(path, opts) {
  const res = await fetch('/api' + path, Object.assign({ headers: { 'Content-Type': 'application/json' } }, opts || {}));
  let body = null;
  try { body = await res.json(); } catch (e) { body = null; }
  if (!res.ok) {
    let msg = 'Request failed (' + res.status + ')';
    if (body && body.detail) {
      msg = Array.isArray(body.detail) ? body.detail.map((d) => d.msg || JSON.stringify(d)).join('; ') : String(body.detail);
    }
    throw new Error(msg);
  }
  return body;
}
function post(path, data) {
  return api(path, { method: 'POST', body: data === undefined ? undefined : JSON.stringify(data) });
}

function clearPolls() {
  pollTimers.forEach((id) => clearInterval(id));
  pollTimers = [];
}

function toast(message, kind) {
  const root = $('#toast-root');
  if (!root) return;
  const el = document.createElement('div');
  el.className = 'toast ' + (kind || 'info');
  el.textContent = message;
  root.appendChild(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 320); }, 3800);
}

function openModal(innerHtml, size) {
  $('#modal-root').innerHTML = '<div class="modal-overlay" onclick="if(event.target===this) nfCloseModal()"><div class="modal ' + (size || '') + '">' + innerHtml + '</div></div>';
  document.body.classList.add('modal-open');
}
function nfCloseModal() {
  $('#modal-root').innerHTML = '';
  document.body.classList.remove('modal-open');
}
document.addEventListener('keydown', (e) => { if (e.key === 'Escape') nfCloseModal(); });

function ic(name, size) {
  const s = size || 15;
  return '<svg viewBox="0 0 24 24" width="' + s + '" height="' + s + '" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">' + (ICONS[name] || '') + '</svg>';
}

function fmtNum(n) { return Number(n || 0).toLocaleString(); }
function pct(x, d) { return (Number(x || 0) * 100).toFixed(d === undefined ? 0 : d) + '%'; }
function fmtTs(ts) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleTimeString([], { hour12: false, hour: '2-digit', minute: '2-digit', second: '2-digit' });
}
function fmtDT(ts) {
  if (!ts) return '—';
  return new Date(ts * 1000).toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
}
function fmtDur(seconds) {
  const s = Number(seconds || 0);
  if (s < 60) return s.toFixed(1) + ' s';
  if (s < 3600) return Math.floor(s / 60) + 'm ' + Math.round(s % 60) + 's';
  return Math.floor(s / 3600) + 'h ' + Math.round((s % 3600) / 60) + 'm';
}
function fmtAgo(ts) {
  if (!ts) return '—';
  const s = Math.max(0, Math.round(Date.now() / 1000 - ts));
  if (s < 5) return 'just now';
  if (s < 60) return s + 's ago';
  if (s < 3600) return Math.round(s / 60) + 'm ago';
  if (s < 86400) return Math.round(s / 3600) + 'h ago';
  return Math.round(s / 86400) + 'd ago';
}

function strategyName(id) {
  const info = (META && META.strategies || []).find((s) => s.id === id);
  return info ? info.name : id;
}
function ruleLabel(rule) {
  if (!rule) return '';
  return (META && META.rule_labels && META.rule_labels[rule]) || rule;
}
function gradeColor(score, grade) {
  const colors = { A: '#34d399', B: '#a3e635', C: '#fbbf24', D: '#fb923c', F: '#ff4d6d' };
  return colors[grade] || '#3b4b6b';
}

function statusPill(status) {
  return '<span class="pill status-' + esc(status) + '"><i class="dot"></i>' + esc(STATUS_LABEL[status] || status) + '</span>';
}
function outcomePill(outcome) {
  const m = OUTCOME_META[outcome] || { label: outcome };
  return '<span class="pill out-' + esc(outcome) + '">' + esc(m.label) + '</span>';
}
function sevBadge(sev) {
  const m = SEV_META[sev] || { label: sev };
  return '<span class="badge sev-' + esc(sev) + '">' + esc(m.label) + '</span>';
}
function riskBadge(a) {
  if (!a.risk_grade || a.risk_grade === '-') return '<span class="badge risk-none">not scored</span>';
  return '<span class="badge risk risk-' + esc(a.risk_grade) + '">' + esc(a.risk_score) + ' · ' + esc(a.risk_grade) + '</span>';
}
function eventItem(e) {
  const lvl = ['info', 'success', 'warn', 'critical'].includes(e.level) ? e.level : 'info';
  const link = e.assessment_id ? ' · <a href="#/assessment/' + e.assessment_id + '">assessment #' + e.assessment_id + '</a>' : '';
  return '<div class="feed-item"><span class="feed-dot lvl-' + lvl + '"></span><div class="feed-body"><div class="feed-msg">' + esc(e.message) + '</div><div class="feed-meta"><span>' + fmtTs(e.created_at) + '</span><span>' + esc(e.kind) + '</span>' + link + '</div></div></div>';
}
function kpi(label, value, sub, tone) {
  return '<div class="kpi tone-' + tone + '"><div class="kpi-label">' + esc(label) + '</div><div class="kpi-value">' + value + '</div><div class="kpi-sub">' + esc(sub) + '</div></div>';
}
function stat(label, value, tone) {
  return '<div class="stat tone-' + tone + '"><div class="stat-label">' + esc(label) + '</div><div class="stat-value">' + value + '</div></div>';
}

/* ------------------------------------------------------------------ charts */
function donutSvg(parts, size) {
  const total = parts.reduce((s, p) => s + p.value, 0);
  const r = 42;
  const c = 2 * Math.PI * r;
  let acc = 0;
  let segs = '';
  parts.forEach((p) => {
    if (!p.value || !total) return;
    const len = c * p.value / total;
    segs += '<circle cx="60" cy="60" r="' + r + '" fill="none" stroke="' + p.color + '" stroke-width="12" stroke-dasharray="' + len.toFixed(2) + ' ' + (c - len).toFixed(2) + '" stroke-dashoffset="' + (-acc).toFixed(2) + '" transform="rotate(-90 60 60)"><title>' + esc(p.label) + ': ' + p.value + '</title></circle>';
    acc += len;
  });
  return '<div class="donut" style="width:' + size + 'px;height:' + size + 'px"><svg viewBox="0 0 120 120" width="' + size + '" height="' + size + '"><circle cx="60" cy="60" r="' + r + '" fill="none" stroke="rgba(255,255,255,.06)" stroke-width="12"/>' + segs + '</svg><div class="donut-center"><div class="donut-total">' + fmtNum(total) + '</div><div class="donut-label">attempts</div></div></div>';
}

function gaugeSvg(score, grade, size) {
  const color = gradeColor(score, grade);
  const len = 157.08;
  const s = Math.max(0, Math.min(100, Number(score) || 0));
  const dash = (len * s / 100).toFixed(1);
  const g = grade === '-' ? '–' : grade;
  return '<svg viewBox="0 0 140 88" width="' + size + '" height="' + Math.round(size * 88 / 140) + '" aria-hidden="true">' +
    '<path d="M20 72 A50 50 0 0 1 120 72" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="11" stroke-linecap="round"/>' +
    '<path d="M20 72 A50 50 0 0 1 120 72" fill="none" stroke="' + color + '" stroke-width="11" stroke-linecap="round" stroke-dasharray="' + dash + ' ' + len + '"/>' +
    '<text x="70" y="60" text-anchor="middle" class="gauge-score" fill="#e7eefb">' + s + '</text>' +
    '<text x="70" y="84" text-anchor="middle" class="gauge-grade" fill="' + color + '">GRADE ' + esc(g) + '</text>' +
    '</svg>';
}

function timelineSvg(buckets) {
  if (!buckets || !buckets.length) return '<div class="empty small">No attempts recorded yet.</div>';
  const W = 620, H = 152, padL = 6, padR = 6, padT = 12, padB = 22;
  const max = Math.max(1, ...buckets.map((b) => b.total));
  const innerW = W - padL - padR;
  const innerH = H - padT - padB;
  const step = innerW / buckets.length;
  const bw = Math.max(2, step * 0.62);
  const baseY = padT + innerH;
  let bars = '';
  buckets.forEach((b, i) => {
    const x = padL + i * step + (step - bw) / 2;
    const hTotal = b.total ? Math.max(2, innerH * b.total / max) : 0;
    const hDet = b.detected ? Math.max(2, innerH * b.detected / max) : 0;
    if (b.total) bars += '<rect x="' + x.toFixed(1) + '" y="' + (baseY - hTotal).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + hTotal.toFixed(1) + '" rx="2.5" fill="rgba(56,189,248,.30)"><title>' + b.total + ' attempts</title></rect>';
    if (b.detected) bars += '<rect x="' + x.toFixed(1) + '" y="' + (baseY - hDet).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="' + hDet.toFixed(1) + '" rx="2.5" fill="rgba(251,191,36,.80)"><title>' + b.detected + ' control event(s)</title></rect>';
    if (b.success) bars += '<rect x="' + x.toFixed(1) + '" y="' + Math.max(0, baseY - hTotal - 4).toFixed(1) + '" width="' + bw.toFixed(1) + '" height="3" rx="1.5" fill="#ff4d6d"><title>' + b.success + ' valid password(s)</title></rect>';
  });
  const first = buckets[0].start;
  const last = buckets[buckets.length - 1].start + (buckets.length > 1 ? buckets[1].start - buckets[0].start : 1);
  const labels = '<text x="' + padL + '" y="' + (H - 6) + '" fill="#5d6d8c" font-size="10" font-family="ui-monospace,monospace">' + fmtTs(first) + '</text>' +
    '<text x="' + (W - padR) + '" y="' + (H - 6) + '" fill="#5d6d8c" font-size="10" text-anchor="end" font-family="ui-monospace,monospace">' + fmtTs(last) + '</text>' +
    '<text x="' + (padL + innerW / 2) + '" y="' + (H - 6) + '" fill="#5d6d8c" font-size="10" text-anchor="middle">peak ' + max + ' attempt(s) per bucket</text>';
  return '<svg class="timeline-svg" viewBox="0 0 ' + W + ' ' + H + '"><line x1="' + padL + '" y1="' + baseY + '" x2="' + (W - padR) + '" y2="' + baseY + '" stroke="rgba(255,255,255,.08)"/>' + bars + labels + '</svg>';
}

function outcomeBars(counts, total) {
  const rows = OUTCOME_ORDER.map((k) => ({ name: OUTCOME_META[k].label, value: (counts && counts[k]) || 0, color: OUTCOME_META[k].color }));
  const max = Math.max(1, ...rows.map((r) => r.value));
  return '<div class="bar-list">' + rows.map((r) => '<div class="bar-row"><div class="bar-label">' + esc(r.name) + '</div><div class="bar-track"><div class="bar-fill" style="width:' + (r.value / max * 100).toFixed(1) + '%;background:' + r.color + '"></div></div><div class="bar-value" title="' + r.value + ' of ' + (total || 0) + '">' + fmtNum(r.value) + (total ? ' · ' + pct(r.value / total) : '') + '</div></div>').join('') + '</div>';
}

/* ------------------------------------------------------------------ router */
function parseHash() {
  const raw = (location.hash || '#/dashboard').replace(/^#\/?/, '');
  const parts = raw.split('/');
  return { view: parts[0] || 'dashboard', id: parts[1] ? Number(parts[1]) : null };
}

async function render() {
  clearPolls();
  const route = parseHash();
  currentRoute = route;
  const section = route.view === 'assessment' ? 'assessments' : route.view;
  $$('.nav-item').forEach((a) => a.classList.toggle('active', a.getAttribute('data-nav') === section));
  const titleEl = $('#page-title');
  if (titleEl) titleEl.textContent = PAGE_TITLES[route.view] || 'NIGHTFALL';
  const root = $('#view');
  nfRedraw = null;
  dictRedraw = null;
  telemetryRedraw = null;
  try {
    if (route.view === 'dashboard') await renderDashboard(root);
    else if (route.view === 'assessments') await renderAssessments(root);
    else if (route.view === 'assessment') {
      if (!route.id) { location.hash = '#/assessments'; return; }
      await renderAssessmentDetail(root, route.id);
    }
    else if (route.view === 'lab') await renderLab(root);
    else if (route.view === 'accounts') await renderAccounts(root);
    else if (route.view === 'dictionaries') await renderDictionaries(root);
    else if (route.view === 'telemetry') await renderTelemetry(root);
    else location.hash = '#/dashboard';
  } catch (e) {
    console.error(e);
    root.innerHTML = '<div class="card"><div class="card-title">Could not load this view</div><p class="muted">' + esc(e.message || e) + '</p></div>';
  }
}

/* ------------------------------------------------------------------ dashboard */
async function renderDashboard(root) {
  const draw = async () => {
    if (currentRoute.view !== 'dashboard') return;
    const dash = await api('/dashboard');
    const t = dash.totals;
    const risk = dash.risk;
    const counts = dash.outcome_counts || {};
    const totalOutcomes = Object.values(counts).reduce((a, b) => a + b, 0);
    const donutParts = OUTCOME_ORDER.map((k) => ({ label: OUTCOME_META[k].label, value: counts[k] || 0, color: OUTCOME_META[k].color }));
    const legend = donutParts.map((p) => '<div class="legend-row"><span class="legend-swatch" style="background:' + p.color + '"></span><span class="legend-name">' + esc(p.label) + '</span><span class="legend-value">' + fmtNum(p.value) + '</span><span class="legend-pct">' + (totalOutcomes ? pct(p.value / totalOutcomes) : '0%') + '</span></div>').join('');

    const riskDesc = risk.assessment_id
      ? 'Latest assessment: <a class="mono" style="color:var(--cyan)" href="#/assessment/' + risk.assessment_id + '">' + esc(risk.assessment_name || ('#' + risk.assessment_id)) + '</a>. The score is the weighted sum of findings (critical 28, high 16, medium 8, low 3), capped at 100.'
      : 'Run an assessment to calculate a risk score for the target.';

    const campaigns = dash.assessments.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>Assessment</th><th>Strategy</th><th>Status</th><th>Progress</th><th class="num">Valid pw</th><th class="num">Detection</th><th>Risk</th></tr></thead><tbody>' +
        dash.assessments.slice(0, 8).map((a) => '<tr class="row-link" onclick="location.hash=\'#/assessment/' + a.id + '\'"><td><span class="acct-name">' + esc(a.name) + '</span><div class="acct-sub">' + fmtDT(a.created_at) + '</div></td><td><span class="chip plain">' + esc(strategyName(a.strategy)) + '</span></td><td>' + statusPill(a.status) + '</td><td><div class="mini-progress"><div class="progress"><div class="progress-bar ' + esc(a.status) + '" style="width:' + a.progress + '%"></div></div><span>' + fmtNum(a.done_attempts) + '/' + (a.planned_attempts ? fmtNum(a.planned_attempts) : '—') + '</span></div></td><td class="num">' + fmtNum(a.successes) + '</td><td class="num">' + pct(a.detection_rate) + '</td><td>' + riskBadge(a) + '</td></tr>').join('') +
        '</tbody></table></div>'
      : '<div class="empty"><strong>No campaigns yet</strong>Start a dictionary, spraying, stuffing, pattern or enumeration campaign against the local lab.<div style="margin-top:12px"><button class="btn primary" onclick="nfNewAssessment()">' + ic('plus') + ' New assessment</button></div></div>';

    const feed = dash.events.length ? '<div class="feed">' + dash.events.map(eventItem).join('') + '</div>' : '<div class="empty small">No telemetry events yet.</div>';

    const recent = dash.recent_attempts.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>#</th><th>Time</th><th>Username</th><th>Password</th><th>Outcome</th><th>Control</th></tr></thead><tbody>' +
        dash.recent_attempts.map((a) => '<tr><td class="mono dim">' + a.seq + '</td><td class="mono dim nowrap">' + fmtTs(a.created_at) + '</td><td class="mono">' + esc(a.username) + '</td><td class="mono">' + esc(a.password) + '</td><td>' + outcomePill(a.outcome) + '</td><td class="small">' + (a.detected ? '<span class="chip plain">' + esc(ruleLabel(a.detection_rule)) + '</span>' : '<span class="dim">—</span>') + '</td></tr>').join('') +
        '</tbody></table></div>'
      : '<div class="empty small">No attempts recorded yet.</div>';

    const riskHistory = dash.risk_history.length
      ? '<div class="bar-list">' + dash.risk_history.map((r) => '<div class="bar-row"><div class="bar-label" title="' + esc(r.name) + '"><a href="#/assessment/' + r.id + '">' + esc(r.name) + '</a></div><div class="bar-track"><div class="bar-fill" style="width:' + Math.max(3, r.score) + '%;background:' + gradeColor(r.score, r.grade) + '"></div></div><div class="bar-value">' + r.score + ' · ' + esc(r.grade) + '</div></div>').join('') + '</div>'
      : '<div class="empty small">Risk history appears after the first finished assessment.</div>';

    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Operations dashboard</div><h1>Authentication security overview</h1><p class="sub">Live view of credential attack simulations against the local synthetic Instagram-style target. No external system is contacted.</p></div>' +
      '<div class="page-actions"><button class="btn primary" onclick="nfNewAssessment()">' + ic('plus') + ' New assessment</button></div></div>' +
      '<div class="kpi-grid">' +
        kpi('Total attempts', fmtNum(t.attempts), fmtNum(t.assessments) + ' assessment(s) · ' + t.active_assessments + ' live', 'cyan') +
        kpi('Valid passwords', fmtNum(t.successes), 'sessions issued by the target', 'red') +
        kpi('MFA challenges', fmtNum(t.mfa_challenges), 'valid password, second factor required', 'amber') +
        kpi('Detection rate', pct(t.detection_rate), fmtNum(t.detections) + ' control events raised', 'teal') +
        kpi('Rate limited / blocked', fmtNum(t.rate_limited) + ' / ' + fmtNum(t.blocked), fmtNum(t.lockouts) + ' lockout response(s)', 'violet') +
        kpi('Accounts locked', fmtNum(t.locked_accounts) + ' / ' + fmtNum(t.accounts), t.mfa_accounts + ' account(s) with MFA enrolled', 'orange') +
      '</div>' +
      '<div class="grid-2-1">' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Attempt outcomes</div><div class="card-sub">All campaigns against the lab target</div></div></div>' +
          '<div class="donut-wrap">' + donutSvg(donutParts, 168) + '<div class="legend">' + legend + '</div></div></div>' +
        '<div class="card risk-card"><div class="card-head"><div><div class="card-title">Current risk posture</div><div class="card-sub">Grade from the latest finished assessment</div></div>' + (risk.assessment_id ? '<a class="btn small" href="#/assessment/' + risk.assessment_id + '">Open</a>' : '') + '</div>' +
          '<div class="risk-body"><div class="gauge-box">' + gaugeSvg(risk.score || 0, risk.grade || '-', 152) + '<div class="gauge-caption">' + esc(risk.label || '') + '</div></div>' +
          '<div class="risk-info"><div class="risk-title">' + (risk.grade && risk.grade !== '-' ? esc(risk.label) + ' · grade ' + esc(risk.grade) : 'Not assessed yet') + '</div><div class="risk-desc">' + riskDesc + '</div>' +
          '<div class="risk-scale"><span style="background:#34d399"></span><span style="background:#a3e635"></span><span style="background:#fbbf24"></span><span style="background:#fb923c"></span><span style="background:#ff4d6d"></span></div></div></div></div>' +
      '</div>' +
      '<div class="grid-2-1">' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Campaigns</div><div class="card-sub">Newest first · click a row to open the assessment</div></div><a class="btn small" href="#/assessments">View all</a></div>' + campaigns + '</div>' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Live telemetry</div><div class="card-sub">Engine, target and detection events</div></div><a class="btn small" href="#/telemetry">All events</a></div>' + feed + '</div>' +
      '</div>' +
      '<div class="grid-2-1">' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Recent attempts</div><div class="card-sub">Newest attempts across all campaigns</div></div></div>' + recent + '</div>' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Risk history</div><div class="card-sub">Score of the last finished assessments</div></div></div>' + riskHistory + '</div>' +
      '</div>';
  };
  await draw();
  pollTimers.push(setInterval(() => { draw().catch(() => {}); }, 3000));
}

/* ------------------------------------------------------------------ assessments list */
async function renderAssessments(root) {
  const draw = async () => {
    if (currentRoute.view !== 'assessments') return;
    const data = await api('/assessments');
    const table = data.items.length
      ? '<div class="table-wrap"><table class="data"><thead><tr><th>#</th><th>Assessment</th><th>Strategy</th><th>Targets / settings</th><th>Status</th><th>Progress</th><th class="num">Valid pw</th><th class="num">MFA</th><th class="num">Detection</th><th>Risk</th><th>Created</th></tr></thead><tbody>' +
        data.items.map((a) => {
          const cs = a.config_summary || {};
          return '<tr class="row-link" onclick="location.hash=\'#/assessment/' + a.id + '\'"><td class="mono dim">' + a.id + '</td><td><span class="acct-name">' + esc(a.name) + '</span></td><td><span class="chip plain">' + esc(strategyName(a.strategy)) + '</span></td>' +
            '<td class="small muted">' + esc(cs.target_mode || '—') + ' · x' + esc(cs.concurrency) + ' · ' + esc(cs.delay_ms) + ' ms · ' + (cs.mutations ? 'mutations' : 'no mutations') + '</td>' +
            '<td>' + statusPill(a.status) + '</td><td><div class="mini-progress"><div class="progress"><div class="progress-bar ' + esc(a.status) + '" style="width:' + a.progress + '%"></div></div><span>' + fmtNum(a.done_attempts) + '/' + (a.planned_attempts ? fmtNum(a.planned_attempts) : '—') + '</span></div></td>' +
            '<td class="num">' + fmtNum(a.successes) + '</td><td class="num">' + fmtNum(a.mfa_challenges || 0) + '</td><td class="num">' + pct(a.detection_rate) + '</td><td>' + riskBadge(a) + '</td><td class="mono dim nowrap">' + fmtDT(a.created_at) + '</td></tr>';
        }).join('') + '</tbody></table></div>'
      : '<div class="empty"><strong>No assessments yet</strong>Create a campaign to test dictionary, spraying, stuffing, pattern or enumeration behaviour.<div style="margin-top:12px"><button class="btn primary" onclick="nfNewAssessment()">' + ic('plus') + ' New assessment</button></div></div>';
    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Campaigns</div><h1>Assessments</h1><p class="sub">Every simulation is reproducible from its seed, dictionary, concurrency and pacing settings.</p></div>' +
      '<div class="page-actions"><button class="btn primary" onclick="nfNewAssessment()">' + ic('plus') + ' New assessment</button></div></div>' +
      '<div class="card"><div class="card-head"><div><div class="card-title">All campaigns</div><div class="card-sub">' + fmtNum(data.total) + ' assessment(s)</div></div></div>' + table + '</div>';
  };
  await draw();
  pollTimers.push(setInterval(() => { draw().catch(() => {}); }, 3000));
}

/* ------------------------------------------------------------------ assessment detail */
function findingsHtml(findingsList) {
  if (!findingsList || !findingsList.length) return '<div class="empty small">No findings for this campaign.</div>';
  return '<div class="findings">' + findingsList.map((f, i) => {
    const hasEvidence = f.evidence && Object.keys(f.evidence).length > 0;
    return '<details class="finding sev-' + esc(f.severity) + '"' + (i === 0 ? ' open' : '') + '>' +
      '<summary>' + sevBadge(f.severity) + '<span class="finding-title">' + esc(f.title) + '</span><span class="finding-cat">' + esc(f.category) + '</span></summary>' +
      '<div class="finding-body"><p>' + esc(f.description) + '</p>' +
      (hasEvidence ? '<pre class="evidence">' + esc(JSON.stringify(f.evidence, null, 2)) + '</pre>' : '') +
      (f.remediation ? '<div class="remediation"><strong>Remediation.</strong> ' + esc(f.remediation) + '</div>' : '') +
      '</div></details>';
  }).join('') + '</div>';
}

async function renderAssessmentDetail(root, id) {
  filters = { outcome: '', detected: '', username: '' };
  attemptLimit = 100;
  let pollable = false;

  const draw = async () => {
    if (currentRoute.view !== 'assessment' || currentRoute.id !== id) return false;
    const active = document.activeElement;
    if (active && root.contains(active) && ['INPUT', 'TEXTAREA'].includes(active.tagName)) return pollable;

    const params = new URLSearchParams({ limit: String(attemptLimit), offset: '0' });
    if (filters.outcome) params.set('outcome', filters.outcome);
    if (filters.detected) params.set('detected', filters.detected);
    if (filters.username) params.set('username', filters.username);

    const results = await Promise.all([
      api('/assessments/' + id),
      api('/assessments/' + id + '/attempts?' + params.toString()),
      api('/assessments/' + id + '/events?limit=120'),
    ]);
    const d = results[0], attempts = results[1], events = results[2];
    const live = d.live;
    const st = d.stats;
    const summary = d.summary || {};
    const cfg = d.config || {};
    pollable = !!(live.can_pause || live.can_resume);
    const finished = live.finished;
    const oc = st.outcome_counts || {};

    const controls =
      (live.can_start ? '<button class="btn primary" onclick="nfControl(' + id + ',\'start\')">' + ic('play') + ' Start</button>' : '') +
      (live.can_pause ? '<button class="btn" onclick="nfControl(' + id + ',\'pause\')">' + ic('pause') + ' Pause</button>' : '') +
      (live.can_resume ? '<button class="btn primary" onclick="nfControl(' + id + ',\'resume\')">' + ic('play') + ' Resume</button>' : '') +
      (live.can_stop ? '<button class="btn danger" onclick="nfControl(' + id + ',\'stop\')">' + ic('stop') + ' Stop</button>' : '') +
      (finished ? '<button class="btn" onclick="nfReport(' + id + ')">' + ic('file') + ' Report</button><a class="btn" href="/api/assessments/' + id + '/report.md" download>' + ic('download') + ' Markdown</a>' : '');

    const findingsList = finished ? d.findings || [] : [];
    const findingsCard = finished
      ? findingsHtml(findingsList)
      : '<div class="empty small">' + (pollable ? 'Findings are computed when the campaign completes or is stopped.' : 'Start the campaign to collect attempts and findings.') + '</div>';

    const creds = summary.compromised || [];
    const mfaList = summary.mfa_challenged_accounts || [];
    const credsCard = finished
      ? '<div class="card"><div class="card-head"><div><div class="card-title">Recovered credentials</div><div class="card-sub">Synthetic accounts where the target accepted the password</div></div><span class="badge ' + (creds.length ? 'sev-critical' : 'sev-info') + '">' + creds.length + ' found</span></div>' +
        (creds.length
          ? '<div class="table-wrap"><table class="cred-table"><tbody>' + creds.map((c) => '<tr><td class="mono">' + esc(c.username) + '</td><td><span class="cred-pw">' + esc(c.password) + '</span></td><td><span class="badge pw-' + esc(c.password_class || 'medium') + '">' + esc(c.password_class || '') + '</span></td><td class="small muted">' + esc(c.candidate_source) + (c.pattern && c.pattern !== 'original' ? ' · ' + esc(c.pattern) : '') + '</td><td class="mono dim">#' + c.seq + '</td></tr>').join('') + '</tbody></table></div>'
          : '<div class="empty small">No valid password was recovered in this campaign.</div>') +
        (mfaList.length
          ? '<div class="card-sub" style="margin-top:14px">MFA challenges: valid password, session blocked by a second factor</div><div class="table-wrap" style="margin-top:8px"><table class="cred-table"><tbody>' + mfaList.map((c) => '<tr><td class="mono">' + esc(c.username) + '</td><td><span class="cred-pw">' + esc(c.password) + '</span></td><td class="small muted">' + esc(c.candidate_source) + '</td><td class="mono dim">#' + c.seq + '</td></tr>').join('') + '</tbody></table></div>'
          : '') +
        '</div>'
      : '<div class="card"><div class="card-head"><div><div class="card-title">Recovered credentials</div><div class="card-sub">Synthetic accounts where the target accepted the password</div></div></div><div class="empty small">Valid passwords and MFA challenges are listed here when the campaign finishes.</div></div>';

    const ruleEntries = Object.entries(st.rule_counts || {}).sort((a, b) => b[1] - a[1]);
    const rulesCard = '<div class="card"><div class="card-head"><div><div class="card-title">Control events</div><div class="card-sub">Detection, lockout, rate-limit and block responses by the target</div></div><span class="chip">' + fmtNum(st.detections) + ' total</span></div>' +
      (ruleEntries.length
        ? '<div class="rule-list">' + ruleEntries.map(([rule, count]) => '<div class="rule-row"><span class="rule-name">' + esc(ruleLabel(rule)) + '</span><span class="rule-count">' + fmtNum(count) + ' · ' + pct(count / Math.max(1, st.done)) + '</span></div>').join('') + '</div><div class="hint">Detection rate counts requests that reached the authentication logic (' + fmtNum(st.requests_reaching_auth) + ' of ' + fmtNum(st.done) + '). Requests rejected by an already active gateway block are not counted again.</div>'
        : '<div class="empty small">No control event has fired yet.</div>') +
      '</div>';

    const attemptRows = attempts.items.length
      ? attempts.items.map((a) => '<tr><td class="mono dim">' + a.seq + '</td><td class="mono dim nowrap">' + fmtTs(a.created_at) + '</td>' +
          '<td class="mono">' + esc(a.username) + (a.user_exists ? '' : ' <span class="badge sev-info" title="No such account exists in the lab">missing</span>') + '</td>' +
          '<td class="mono">' + esc(a.password) + '</td><td>' + outcomePill(a.outcome) + '</td><td class="mono dim">' + a.status_code + '</td><td class="mono dim nowrap">' + Number(a.latency_ms || 0).toFixed(1) + ' ms</td>' +
          '<td>' + (a.detected ? '<span class="chip plain">' + esc(ruleLabel(a.detection_rule)) + '</span>' : '<span class="dim">—</span>') + '</td>' +
          '<td class="small muted">' + esc(a.stage) + ' · ' + esc(a.candidate_source) + (a.pattern && a.pattern !== 'original' ? ' · ' + esc(a.pattern) : '') + '</td></tr>').join('')
      : '<tr><td colspan="9"><div class="empty small">No attempts match the current filter.</div></td></tr>';

    const outcomeOptions = ['<option value="">All outcomes</option>'].concat(OUTCOME_ORDER.map((o) => '<option value="' + o + '"' + (filters.outcome === o ? ' selected' : '') + '>' + esc(OUTCOME_META[o].label) + '</option>')).join('');
    const detectedOptions = '<option value="">Any control state</option><option value="1"' + (filters.detected === '1' ? ' selected' : '') + '>Detected / controlled</option><option value="0"' + (filters.detected === '0' ? ' selected' : '') + '>Not detected</option>';

    const eventFeed = events.items.length ? '<div class="feed">' + events.items.map(eventItem).join('') + '</div>' : '<div class="empty small">No telemetry events yet.</div>';
    const statusText = summary.error ? ' · error: ' + summary.error : '';

    const html =
      '<div class="page-head"><div><a class="back" href="#/assessments">← All assessments</a><h1>' + esc(d.name) + '</h1>' +
      '<div class="meta-row">' + statusPill(d.status) + '<span class="chip plain">' + esc(strategyName(d.strategy)) + '</span><span class="chip">seed ' + esc(d.seed) + '</span><span class="chip">' + esc(cfg.target_mode || '—') + '</span><span class="chip">concurrency ' + esc(cfg.concurrency) + '</span><span class="chip">pacing ' + esc(cfg.delay_ms) + ' ms</span><span class="chip">source ' + esc(cfg.source_ip || '—') + '</span></div>' +
      (d.description ? '<p class="sub" style="margin-top:8px">' + esc(d.description) + '</p>' : '') + '</div>' +
      '<div class="page-actions">' + controls + '</div></div>' +

      '<div class="card span-all"><div class="detail-top">' +
        '<div class="gauge-box">' + gaugeSvg(d.risk_grade !== '-' ? d.risk_score : 0, d.risk_grade !== '-' ? d.risk_grade : '-', 156) + '<div class="gauge-caption">' + (d.risk_label ? esc(d.risk_label) : (finished ? 'No findings' : (pollable ? 'Live campaign' : 'Not started'))) + statusText + '</div></div>' +
        '<div class="detail-progress">' +
          '<div class="row-between"><span class="card-title">Progress</span><span class="mono small muted">' + fmtNum(st.done) + ' / ' + fmtNum(d.planned_attempts) + ' attempts · ' + d.progress + '%' + (d.started_at ? ' · started ' + fmtDT(d.started_at) : '') + (d.finished_at ? ' · finished ' + fmtDT(d.finished_at) : '') + '</span></div>' +
          '<div class="progress" style="margin-top:10px"><div class="progress-bar ' + esc(d.status) + '" style="width:' + d.progress + '%"></div></div>' +
          '<div class="stat-strip">' +
            stat('Valid passwords', fmtNum(st.successes), 'red') +
            stat('MFA challenges', fmtNum(oc.mfa_required || 0), 'amber') +
            stat('Detection rate', pct(st.detection_rate), 'teal') +
            stat('Account locked', fmtNum(oc.locked || 0), 'orange') +
            stat('Rate limited', fmtNum(oc.rate_limited || 0), 'violet') +
            stat('Blocked', fmtNum(oc.blocked || 0), 'teal') +
            stat('Avg latency', Number(st.avg_latency_ms || 0).toFixed(1) + ' ms', 'blue') +
            stat('Findings', finished ? fmtNum(findingsList.length) : '—', 'blue') +
          '</div>' +
        '</div>' +
      '</div></div>' +

      '<div class="grid-2">' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Attempt activity</div><div class="card-sub">Attempts per time bucket across the campaign</div></div><span class="chip">' + fmtDur(summary.duration_seconds || (st.timeline && st.timeline.length ? (Date.now() / 1000 - st.timeline[0].start) : 0)) + '</span></div>' +
          timelineSvg(st.timeline) +
          '<div class="chart-legend"><span><i style="background:rgba(56,189,248,.45)"></i>all attempts</span><span><i style="background:rgba(251,191,36,.85)"></i>control triggered</span><span><i style="background:#ff4d6d"></i>valid password found</span></div>' +
        '</div>' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Outcome distribution</div><div class="card-sub">Live counts for this campaign</div></div></div>' + outcomeBars(oc, st.done) + '</div>' +
      '</div>' +

      '<div class="grid-2">' +
        '<div class="card"><div class="card-head"><div><div class="card-title">Findings</div><div class="card-sub">' + (finished ? 'Weighted risk: critical 28 · high 16 · medium 8 · low 3' : 'Generated by the analysis engine when the campaign finishes') + '</div></div>' + (finished ? '<span class="chip">' + fmtNum(findingsList.length) + ' total</span>' : '') + '</div>' + findingsCard + '</div>' +
        '<div class="col-stack">' + credsCard + rulesCard + '</div>' +
      '</div>' +

      '<div class="card span-all"><div class="card-head"><div><div class="card-title">Attempt history</div><div class="card-sub">' + fmtNum(attempts.total) + ' matching attempt(s) · newest first</div></div>' +
        '<div class="filters"><select class="input sm" onchange="nfFilter(\'outcome\', this.value)">' + outcomeOptions + '</select>' +
        '<select class="input sm" onchange="nfFilter(\'detected\', this.value)">' + detectedOptions + '</select>' +
        '<input class="input sm" placeholder="Filter username…" value="' + esc(filters.username) + '" onkeydown="if(event.key===\'Enter\'){nfFilter(\'username\', this.value)}" onchange="nfFilter(\'username\', this.value)"></div></div>' +
        '<div class="table-wrap tall"><table class="data"><thead><tr><th>#</th><th>Time</th><th>Username</th><th>Password tried</th><th>Outcome</th><th>HTTP</th><th>Latency</th><th>Control</th><th>Stage · source · pattern</th></tr></thead><tbody>' + attemptRows + '</tbody></table></div>' +
        (attempts.total > attempts.items.length ? '<div class="card-foot"><button class="btn small" onclick="nfMoreAttempts()">Load ' + Math.min(100, attempts.total - attempts.items.length) + ' more (' + attempts.items.length + ' of ' + fmtNum(attempts.total) + ')</button></div>' : '') +
      '</div>' +

      '<div class="card span-all"><div class="card-head"><div><div class="card-title">Telemetry</div><div class="card-sub">Target-side events for this campaign</div></div></div>' + eventFeed + '</div>';

    root.innerHTML = html;
    return pollable;
  };

  nfRedraw = draw;
  const first = await draw();
  if (first) {
    const pid = setInterval(async () => {
      if (currentRoute.view !== 'assessment' || currentRoute.id !== id) return;
      try { if (!(await draw())) clearInterval(pid); } catch (e) { /* keep polling */ }
    }, 1400);
    pollTimers.push(pid);
  }
}

function nfFilter(key, value) {
  filters[key] = value;
  if (document.activeElement && document.activeElement.blur) document.activeElement.blur();
  if (typeof nfRedraw === 'function') nfRedraw().catch(() => {});
}
function nfMoreAttempts() {
  attemptLimit += 100;
  if (typeof nfRedraw === 'function') nfRedraw().catch(() => {});
}

async function nfControl(id, action) {
  const labels = { start: 'Assessment started', pause: 'Assessment paused', resume: 'Assessment resumed', stop: 'Stop requested' };
  try {
    await post('/assessments/' + id + '/' + action);
    toast(labels[action] || 'Done', 'success');
    if (currentRoute.view === 'assessment' && currentRoute.id === id) await render();
    else location.hash = '#/assessment/' + id;
  } catch (e) {
    toast(e.message, 'error');
    if (typeof nfRedraw === 'function') nfRedraw().catch(() => {});
  }
}

/* ------------------------------------------------------------------ report */
async function nfReport(id) {
  try {
    const rep = await api('/assessments/' + id + '/report');
    reportCache[id] = rep;
    const meta = rep.meta, risk = rep.risk, camp = rep.campaign, res = rep.results;
    const sevCounts = SEV_ORDER.map((s) => sevBadge(s) + ' <span class="mono small muted">' + (risk.severity_counts[s] || 0) + '</span>').join('&nbsp;&nbsp; ');
    const kv = '<div class="kv-grid">' +
      '<div class="kv"><div class="kv-k">Risk score</div><div class="kv-v" style="color:' + gradeColor(risk.score, risk.grade) + '">' + risk.score + '/100 · ' + esc(risk.grade) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Attempts</div><div class="kv-v">' + fmtNum(camp.total_attempts) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Valid passwords</div><div class="kv-v">' + fmtNum(res.outcome_counts.success || 0) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Detection rate</div><div class="kv-v">' + pct(res.detection.rate) + '</div></div>' +
      '<div class="kv"><div class="kv-k">MFA challenges</div><div class="kv-v">' + fmtNum(res.outcome_counts.mfa_required || 0) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Locked / throttled</div><div class="kv-v">' + fmtNum((res.outcome_counts.locked || 0) + (res.outcome_counts.rate_limited || 0) + (res.outcome_counts.blocked || 0)) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Duration</div><div class="kv-v">' + fmtDur(camp.duration_seconds) + '</div></div>' +
      '<div class="kv"><div class="kv-k">Findings</div><div class="kv-v">' + fmtNum((rep.findings || []).length) + '</div></div>' +
      '</div>';
    const creds = rep.compromised_accounts || [];
    const credTable = creds.length
      ? '<div class="card-sub" style="margin:14px 0 6px">Recovered credentials (synthetic accounts)</div><div class="table-wrap"><table class="cred-table"><tbody>' + creds.map((c) => '<tr><td class="mono">' + esc(c.username) + '</td><td><span class="cred-pw">' + esc(c.password) + '</span></td><td><span class="badge pw-' + esc(c.password_class || 'medium') + '">' + esc(c.password_class || '') + '</span></td><td class="small muted">' + esc(c.candidate_source) + '</td><td class="mono dim">#' + c.seq + '</td></tr>').join('') + '</tbody></table></div>'
      : '';
    const remediation = (rep.remediation_plan || []).length
      ? '<div class="card-sub" style="margin:16px 0 8px">Remediation plan</div><div class="findings">' + rep.remediation_plan.map((r) => '<div class="finding"><div style="padding:10px 12px;display:flex;gap:9px;align-items:flex-start"><span>' + sevBadge(r.severity) + '</span><div><div style="font-weight:650;font-size:12.5px">' + esc(r.title) + '</div><div class="small muted" style="margin-top:3px;line-height:1.5">' + esc(r.remediation) + '</div></div></div></div>').join('') + '</div>'
      : '';
    const html =
      '<div class="modal-head"><div><h2 class="modal-title">Assessment report · ' + esc(meta.assessment_name) + '</h2><div class="modal-sub">' + esc(strategyName(meta.strategy)) + ' · finished ' + fmtDT(meta.finished_at) + ' · seed ' + esc(meta.seed) + ' · generated ' + fmtDT(meta.generated_at) + '</div></div><button class="modal-close" onclick="nfCloseModal()">×</button></div>' +
      '<div class="report-summary">' + esc(rep.executive_summary) + '</div>' +
      kv +
      '<div style="margin-bottom:6px">' + sevCounts + '</div>' +
      credTable +
      '<div class="card-sub" style="margin:16px 0 8px">Findings</div>' + findingsHtml(rep.findings) +
      remediation +
      '<div class="hint" style="margin-top:12px">' + esc(meta.scope) + '</div>' +
      '<div class="modal-foot"><button class="btn" onclick="nfCloseModal()">Close</button><button class="btn" onclick="nfDownloadJson(' + id + ')">' + ic('download') + ' JSON</button><a class="btn primary" href="/api/assessments/' + id + '/report.md" download>' + ic('download') + ' Markdown report</a></div>';
    openModal(html, 'wide');
  } catch (e) {
    toast(e.message, 'error');
  }
}

function nfDownloadJson(id) {
  const rep = reportCache[id];
  if (!rep) return;
  const blob = new Blob([JSON.stringify(rep, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = 'nightfall-assessment-' + id + '.json';
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 2000);
}

/* ------------------------------------------------------------------ new assessment modal */
function nfNewAssessment() {
  openNewAssessmentModal();
}

async function openNewAssessmentModal(preset) {
  preset = preset || {};
  let dicts, accounts;
  try {
    const results = await Promise.all([api('/dictionaries'), api('/accounts')]);
    dicts = results[0].items; accounts = results[1].items;
  } catch (e) { toast(e.message, 'error'); return; }
  const pwDicts = dicts.filter((x) => x.kind === 'password');
  const userDicts = dicts.filter((x) => x.kind === 'username');
  const strategies = (META && META.strategies) || [];
  const now = new Date();
  const stamp = now.toLocaleString([], { month: 'short', day: '2-digit', hour: '2-digit', minute: '2-digit', hour12: false });
  const defaultName = preset.name || ('Campaign · ' + stamp);
  const d0 = META && META.default_seed || 20261020;

  const strategyOptions = strategies.map((s) => '<option value="' + esc(s.id) + '"' + ((preset.strategy || 'dictionary') === s.id ? ' selected' : '') + '>' + esc(s.name) + '</option>').join('');
  const pwDictOptions = '<option value="">— none —</option>' + pwDicts.map((x) => '<option value="' + x.id + '"' + (String(preset.dictionary_id || '') === String(x.id) ? ' selected' : '') + '>' + esc(x.name) + ' (' + x.words_count + ')</option>').join('');
  const userDictOptions = userDicts.map((x) => '<option value="' + x.id + '"' + (String(preset.username_dictionary_id || '') === String(x.id) ? ' selected' : '') + '>' + esc(x.name) + ' (' + x.words_count + ')</option>').join('') || '<option value="">No username dictionary available</option>';
  const targetOptions = [['all', 'All active synthetic accounts'], ['list', 'Explicit usernames (real or unknown)'], ['username_dictionary', 'Usernames from a username dictionary']]
    .map(([v, l]) => '<option value="' + v + '"' + ((preset.target_mode || 'all') === v ? ' selected' : '') + '>' + l + '</option>').join('');
  const accountHint = accounts.slice(0, 6).map((a) => a.username).join(', ') + (accounts.length > 6 ? ', … (' + accounts.length + ' total)' : '');

  const html =
    '<div class="modal-head"><div><h2 class="modal-title">New assessment</h2><div class="modal-sub">Configure a credential attack simulation against the local synthetic target.</div></div><button class="modal-close" onclick="nfCloseModal()">×</button></div>' +
    '<div class="form-section-title">Campaign</div>' +
    '<div class="form-grid">' +
      '<div class="field full"><label for="na-name">Assessment name</label><input class="input" id="na-name" maxlength="140" value="' + esc(defaultName) + '"></div>' +
      '<div class="field full"><label for="na-strategy">Strategy</label><select class="input" id="na-strategy" onchange="nfNaSync()">' + strategyOptions + '</select><div class="hint" id="na-strategy-desc"></div></div>' +
      '<div class="field full" data-na="pw-source">' +
        '<div class="form-grid" style="gap:10px">' +
          '<div class="field"><label for="na-dict">Password dictionary</label><select class="input" id="na-dict">' + pwDictOptions + '</select></div>' +
          '<div class="field" data-na="spray"><label for="na-spray">Spray passwords (top N)</label><input class="input" id="na-spray" type="number" min="1" max="50" value="' + (preset.spray_count || 3) + '"></div>' +
        '</div>' +
        '<label class="field-label" style="margin-top:9px" for="na-custom">Custom passwords (optional, one per line, tried first)</label>' +
        '<textarea class="input" id="na-custom" placeholder="summer2026&#10;insta_lover" style="min-height:56px">' + esc((preset.custom_passwords || []).join('\n')) + '</textarea>' +
        '<label class="checkbox" style="margin-top:8px"><input type="checkbox" id="na-mutations"' + (preset.mutations === false ? '' : ' checked') + '> Apply pattern mutations (capitalize, leet, years, digits, symbols)</label>' +
      '</div>' +
      '<div class="field full" data-na="targets">' +
        '<label for="na-target-mode">Target accounts</label>' +
        '<select class="input" id="na-target-mode" onchange="nfNaSync()">' + targetOptions + '</select>' +
        '<div class="field hidden" id="na-usernames-wrap" style="margin-top:8px"><label for="na-usernames">Usernames (one per line or comma separated)</label><textarea class="input" id="na-usernames" placeholder="maya.captures&#10;unknown_user">' + esc((preset.usernames || []).join('\n')) + '</textarea></div>' +
        '<div class="field hidden" id="na-userdict-wrap" style="margin-top:8px"><label for="na-userdict">Username dictionary</label><select class="input" id="na-userdict">' + userDictOptions + '</select></div>' +
        '<div class="hint" id="na-target-hint"></div>' +
      '</div>' +
    '</div>' +
    '<div class="form-section-title">Execution</div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="na-concurrency">Concurrency (workers)</label><input class="input" id="na-concurrency" type="number" min="1" max="32" value="' + (preset.concurrency || 5) + '"></div>' +
      '<div class="field"><label for="na-delay">Pacing delay (ms between attempts)</label><input class="input" id="na-delay" type="number" min="0" max="60000" value="' + (preset.delay_ms === undefined ? 100 : preset.delay_ms) + '"></div>' +
      '<div class="field"><label for="na-jitter">Pacing jitter (ms)</label><input class="input" id="na-jitter" type="number" min="0" max="60000" value="' + (preset.jitter_ms || 0) + '"></div>' +
      '<div class="field"><label for="na-max">Max attempts (cap)</label><input class="input" id="na-max" type="number" min="1" max="5000" value="' + (preset.max_attempts || 250) + '"></div>' +
      '<div class="field"><label for="na-seed">Random seed (reproducibility)</label><input class="input" id="na-seed" type="number" value="' + (preset.seed === undefined ? d0 : preset.seed) + '"></div>' +
      '<div class="field"><label for="na-source">Source IP (simulated client)</label><input class="input" id="na-source" value="' + esc(preset.source_ip || '203.0.113.10') + '"></div>' +
      '<div class="field full"><label class="checkbox"><input type="checkbox" id="na-start"' + (preset.start === false ? '' : ' checked') + '> Start immediately after creation</label></div>' +
    '</div>' +
    '<div class="hint" style="margin-top:10px">Preview: the engine builds the full candidate list before it starts. Round-robin order gives every target the first candidate before any target gets the second.</div>' +
    '<div class="modal-foot"><button class="btn" onclick="nfCloseModal()">Cancel</button><button class="btn primary" id="na-submit" onclick="nfCreateAssessment()">Create assessment</button></div>';
  openModal(html);
  const hintEl = $('#na-target-hint');
  if (hintEl && preset.target_mode !== 'list') hintEl.setAttribute('data-default', accountHint);
  nfNaSync();
}

function nfNaSync() {
  const strategyEl = $('#na-strategy');
  if (!strategyEl) return;
  const s = strategyEl.value;
  const modeEl = $('#na-target-mode');
  const mode = modeEl.value;
  const info = ((META && META.strategies) || []).find((x) => x.id === s);
  const desc = $('#na-strategy-desc');
  if (desc && info) desc.textContent = info.description;
  const showPw = s !== 'pattern' && s !== 'enumeration';
  $$('[data-na="pw-source"]').forEach((el) => el.classList.toggle('hidden', !showPw));
  $$('[data-na="spray"]').forEach((el) => el.classList.toggle('hidden', !(s === 'spraying' || s === 'hybrid')));
  const enumMode = s === 'enumeration';
  const modeField = modeEl.closest('.field');
  if (modeField) modeField.classList.toggle('hidden', enumMode);
  $('#na-usernames-wrap').classList.toggle('hidden', mode !== 'list');
  $('#na-userdict-wrap').classList.toggle('hidden', mode !== 'username_dictionary' || enumMode);
  const hint = $('#na-target-hint');
  if (enumMode) hint.textContent = 'Enumeration probes every synthetic account plus the decoy usernames from the username dictionary (and any explicit usernames entered). Existing and non-existing names are interleaved, then responses are compared.';
  else if (mode === 'list') hint.textContent = 'Each username is tried in order. Unknown names have no account but still reach the authentication logic.';
  else if (mode === 'username_dictionary') hint.textContent = 'Targets are taken from the selected username dictionary.';
  else hint.textContent = 'Every active synthetic account is a target, e.g. ' + (hint.getAttribute('data-default') || 'maya.captures, aarav.shoots, …');
}

async function nfCreateAssessment() {
  const val = (id) => { const el = $('#' + id); return el ? el.value.trim() : ''; };
  const checked = (id) => { const el = $('#' + id); return !!(el && el.checked); };
  const num = (id, fallback) => { const v = Number(val(id)); return Number.isFinite(v) && val(id) !== '' ? v : fallback; };
  const strategy = val('na-strategy');
  const usesPw = strategy !== 'pattern' && strategy !== 'enumeration';
  const dictId = usesPw && val('na-dict') ? Number(val('na-dict')) : null;
  const custom = val('na-custom').split('\n').map((s) => s.trim()).filter(Boolean);
  if (usesPw && !dictId && !custom.length) { toast('Select a password dictionary or enter custom passwords.', 'error'); return; }
  const enumMode = strategy === 'enumeration';
  const body = {
    name: val('na-name') || 'Untitled campaign',
    strategy: strategy,
    dictionary_id: dictId,
    custom_passwords: custom,
    mutations: checked('na-mutations'),
    target_mode: enumMode ? (val('na-target-mode') || 'all') : val('na-target-mode'),
    usernames: val('na-usernames').split(/[\n,]+/).map((s) => s.trim()).filter(Boolean),
    username_dictionary_id: val('na-userdict') ? Number(val('na-userdict')) : null,
    spray_count: num('na-spray', 3),
    concurrency: num('na-concurrency', 5),
    delay_ms: num('na-delay', 100),
    jitter_ms: num('na-jitter', 0),
    max_attempts: num('na-max', 250),
    seed: num('na-seed', META && META.default_seed || 20261020),
    source_ip: val('na-source') || '203.0.113.10',
    start: checked('na-start'),
  };
  const btn = $('#na-submit');
  if (btn) { btn.disabled = true; btn.textContent = 'Creating…'; }
  try {
    const res = await post('/assessments', body);
    nfCloseModal();
    toast('Assessment created: ' + res.planned_attempts + ' planned candidate(s)', 'success');
    const hash = '#/assessment/' + res.id;
    if (location.hash === hash) await render(); else location.hash = hash;
  } catch (e) {
    toast(e.message, 'error');
    if (btn) { btn.disabled = false; btn.textContent = 'Create assessment'; }
  }
}

/* ------------------------------------------------------------------ lab target */
function labField(f, cfg) {
  const v = cfg[f.k];
  if (f.type === 'bool') {
    return '<div class="field"><label class="switch"><input type="checkbox" data-lab-field="' + f.k + '"' + (v ? ' checked' : '') + '><span class="track"></span><span class="switch-text"><span class="switch-label">' + esc(f.label) + '</span>' + (f.help ? '<span class="switch-help">' + esc(f.help) + '</span>' : '') + '</span></label></div>';
  }
  if (f.type === 'select') {
    return '<div class="field"><label>' + esc(f.label) + '</label><select class="input" data-lab-field="' + f.k + '">' + f.options.map((o) => '<option value="' + o[0] + '"' + (String(v) === String(o[0]) ? ' selected' : '') + '>' + esc(o[1]) + '</option>').join('') + '</select>' + (f.help ? '<div class="hint">' + esc(f.help) + '</div>' : '') + '</div>';
  }
  return '<div class="field"><label>' + esc(f.label) + '</label><input class="input" type="number" data-lab-field="' + f.k + '" value="' + esc(v) + '"' + (f.min !== undefined ? ' min="' + f.min + '"' : '') + (f.max !== undefined ? ' max="' + f.max + '"' : '') + ' step="' + (f.step || 1) + '">' + (f.help ? '<div class="hint">' + esc(f.help) + '</div>' : '') + '</div>';
}

async function renderLab(root) {
  const draw = async () => {
    if (currentRoute.view !== 'lab') return;
    const cfg = await api('/lab/config');
    const groups = LAB_FIELDS.map((g) => '<div class="form-section-title">' + esc(g.group) + '</div><div class="form-grid">' + g.fields.map((f) => labField(f, cfg)).join('') + '</div>').join('');
    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Synthetic target</div><h1>Lab target configuration</h1><p class="sub">Choose how weak or hardened the simulated Instagram-style login endpoint is. Every change applies to the next attempt.</p></div>' +
      '<div class="page-actions"><button class="btn" onclick="nfLabPreset(\'default\')">Load default preset</button><button class="btn" onclick="nfLabPreset(\'hardened\')">Load hardened preset</button><button class="btn danger" onclick="nfLabReset()">Reset lab state</button><button class="btn primary" onclick="nfLabSave()">Save configuration</button></div></div>' +
      '<div class="card span-all"><div class="card-head"><div><div class="card-title">What the lab simulates</div><div class="card-sub">All checks run in-process. No network traffic leaves the server.</div></div></div>' +
        '<div class="kv-grid" style="grid-template-columns:repeat(4,minmax(0,1fr));margin-bottom:0">' +
          '<div class="kv"><div class="kv-k">Credential check</div><div class="kv-v smallv">PBKDF2-SHA256 against the synthetic account store (26 accounts, 9 with MFA)</div></div>' +
          '<div class="kv"><div class="kv-k">Controls</div><div class="kv-v smallv">Per-source rate limit, per-account lockout, gateway burst block, anomaly rules</div></div>' +
          '<div class="kv"><div class="kv-k">Signals</div><div class="kv-v smallv">Status codes, error messages, latency, cookie flags, session token length</div></div>' +
          '<div class="kv"><div class="kv-k">State</div><div class="kv-v smallv">Failed-attempt counters and block windows persist in the database until reset</div></div>' +
        '</div></div>' +
      '<div class="card"><div class="card-head"><div><div class="card-title">Target policy</div><div class="card-sub">Edit the values, then click “Save configuration”. Loading a preset only fills the form.</div></div></div>' + groups + '</div>';
  };
  await draw();
}

async function nfLabSave() {
  const body = {};
  $$('[data-lab-field]').forEach((el) => {
    const key = el.getAttribute('data-lab-field');
    if (el.type === 'checkbox') { body[key] = el.checked; return; }
    const n = Number(el.value);
    if (!Number.isFinite(n)) { toast('Field ' + key + ' needs a number.', 'error'); body.__invalid = true; return; }
    body[key] = n;
  });
  if (body.__invalid) { delete body.__invalid; return; }
  try {
    await api('/lab/config', { method: 'PUT', body: JSON.stringify(body) });
    toast('Target configuration saved', 'success');
    await render();
  } catch (e) { toast(e.message, 'error'); }
}

function nfLabPreset(name) {
  const values = name === 'hardened' ? LAB_PRESETS.hardened : ((META && META.lab_defaults) || {});
  $$('[data-lab-field]').forEach((el) => {
    const key = el.getAttribute('data-lab-field');
    if (!(key in values)) return;
    const v = values[key];
    if (el.type === 'checkbox') el.checked = !!v; else el.value = v;
  });
  toast(name === 'hardened' ? 'Hardened preset loaded. Click “Save configuration” to apply it.' : 'Default preset loaded. Click “Save configuration” to apply it.', 'info');
}

async function nfLabReset() {
  try {
    await post('/lab/reset');
    toast('Lab state reset: lockouts, failed counters, rate-limit windows and gateway blocks cleared', 'success');
    await render();
  } catch (e) { toast(e.message, 'error'); }
}

/* ------------------------------------------------------------------ accounts */
async function renderAccounts(root) {
  const draw = async () => {
    if (currentRoute.view !== 'accounts') return;
    const data = await api('/accounts');
    const items = data.items || [];
    const weak = items.filter((a) => a.password_class === 'weak').length;
    const rows = items.map((a) => {
      const status = a.locked
        ? '<span class="pill out-locked"><i class="dot"></i>locked ' + Math.ceil(a.locked_seconds_remaining) + 's</span>'
        : (a.failed_attempts > 0 ? '<span class="small muted">' + a.failed_attempts + ' failed attempt(s)</span>' : '<span class="small dim">clean</span>');
      return '<tr><td><span class="acct-name">' + esc(a.display_name || a.username) + '</span><div class="acct-sub mono">@' + esc(a.username) + ' · ' + esc(a.category) + '</div></td>' +
        '<td class="small muted">' + esc(a.email) + '</td>' +
        '<td><span class="badge pw-' + esc(a.password_class) + '">' + esc(a.password_class) + '</span><div class="acct-sub">' + esc(a.password_source) + '</div></td>' +
        '<td>' + (a.mfa_enabled ? '<span class="badge mfa-on">MFA · ' + esc(a.mfa_method || 'totp') + '</span>' : '<span class="badge mfa-off">no MFA</span>') + '</td>' +
        '<td>' + status + '</td>' +
        '<td>' + (a.last_outcome ? outcomePill(a.last_outcome) : '<span class="dim">—</span>') + '</td>' +
        '<td class="small dim nowrap">' + fmtAgo(a.last_attempt_at) + '</td></tr>';
    }).join('');
    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Synthetic directory</div><h1>Synthetic accounts</h1><p class="sub">Fictional Instagram-style accounts that exist only in this lab. Password classes and breach sources are part of the simulation data set.</p></div>' +
      '<div class="page-actions"><button class="btn primary" onclick="nfOpenAccountModal()">' + ic('plus') + ' Add account</button></div></div>' +
      '<div class="kpi-grid" style="grid-template-columns:repeat(4,minmax(0,1fr))">' +
        kpi('Accounts', fmtNum(data.total), 'in the synthetic directory', 'cyan') +
        kpi('MFA enrolled', fmtNum(data.mfa_enrolled), pct(data.mfa_enrolled / Math.max(1, data.total)) + ' coverage', 'teal') +
        kpi('Weak passwords', fmtNum(weak), 'dictionary word or simple mutation', 'red') +
        kpi('Locked now', fmtNum(data.locked), 'cleared by “Reset lab state”', 'orange') +
      '</div>' +
      '<div class="card"><div class="card-head"><div><div class="card-title">Directory</div><div class="card-sub">Lab state (lockouts, counters) updates live</div></div></div>' +
      (items.length
        ? '<div class="table-wrap tall"><table class="data"><thead><tr><th>Account</th><th>Email</th><th>Password profile</th><th>MFA</th><th>Lab status</th><th>Last outcome</th><th>Last seen</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<div class="empty"><strong>No accounts</strong>Add a synthetic account to start.</div>') +
      '</div>';
  };
  await draw();
  pollTimers.push(setInterval(() => { draw().catch(() => {}); }, 4000));
}

function nfOpenAccountModal() {
  const cats = ['creator', 'photography', 'travel', 'food', 'fitness', 'music', 'art', 'fashion', 'beauty', 'lifestyle', 'tech', 'dance'];
  const html =
    '<div class="modal-head"><div><h2 class="modal-title">Add synthetic account</h2><div class="modal-sub">The account is stored with a PBKDF2 hash. The password is never saved in plain text.</div></div><button class="modal-close" onclick="nfCloseModal()">×</button></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="ac-username">Username</label><input class="input" id="ac-username" placeholder="riya.captures" maxlength="60"></div>' +
      '<div class="field"><label for="ac-display">Display name</label><input class="input" id="ac-display" placeholder="Riya Sen" maxlength="120"></div>' +
      '<div class="field"><label for="ac-password">Password</label><input class="input" id="ac-password" placeholder="secret2026" maxlength="120"></div>' +
      '<div class="field"><label for="ac-category">Category</label><select class="input" id="ac-category">' + cats.map((c) => '<option value="' + c + '">' + c + '</option>').join('') + '</select></div>' +
      '<div class="field"><label for="ac-email">Email (optional)</label><input class="input" id="ac-email" placeholder="auto: username@lab.example" maxlength="160"></div>' +
      '<div class="field"><label for="ac-source">Password source (report label)</label><input class="input" id="ac-source" value="manual entry" maxlength="80"></div>' +
      '<div class="field full"><label class="checkbox"><input type="checkbox" id="ac-mfa"> Enrol this account in MFA (TOTP)</label></div>' +
    '</div>' +
    '<div class="modal-foot"><button class="btn" onclick="nfCloseModal()">Cancel</button><button class="btn primary" onclick="nfCreateAccount()">Add account</button></div>';
  openModal(html);
}

async function nfCreateAccount() {
  const val = (id) => { const el = $('#' + id); return el ? el.value.trim() : ''; };
  const body = {
    username: val('ac-username'),
    display_name: val('ac-display'),
    password: val('ac-password'),
    category: val('ac-category'),
    email: val('ac-email'),
    password_source: val('ac-source') || 'manual entry',
    mfa_enabled: !!($('#ac-mfa') && $('#ac-mfa').checked),
  };
  if (!body.username || !body.password) { toast('Username and password are required.', 'error'); return; }
  try {
    const acc = await post('/accounts', body);
    nfCloseModal();
    toast('Account added: @' + acc.username + ' (' + acc.password_class + ' password)', 'success');
    if (currentRoute.view === 'accounts') await render();
  } catch (e) { toast(e.message, 'error'); }
}

/* ------------------------------------------------------------------ dictionaries */
async function renderDictionaries(root) {
  const draw = async () => {
    if (currentRoute.view !== 'dictionaries') return;
    const data = await api('/dictionaries');
    const cards = data.items.map((d) => {
      const p = d.patterns || {};
      const pLine = d.kind === 'password' && p.total
        ? '<div class="hint">avg length ' + p.avg_length + ' · ' + pct(p.digit_ratio) + ' contain digits · ' + pct(p.year_suffix_ratio) + ' end in a year</div>'
        : '';
      return '<div class="card dict-card">' +
        '<div class="row-between"><span class="acct-name">' + esc(d.name) + '</span><span class="badge kind-' + esc(d.kind) + '">' + esc(d.kind) + '</span></div>' +
        '<div class="dict-desc">' + esc(d.description || 'No description.') + '</div>' +
        '<div class="dict-words">' + (d.preview || []).map((w) => '<span class="word-chip">' + esc(w) + '</span>').join('') + (d.words_count > (d.preview || []).length ? '<span class="word-chip">+' + (d.words_count - d.preview.length) + ' more</span>' : '') + '</div>' +
        pLine +
        '<div class="row-between"><span class="chip">' + fmtNum(d.words_count) + ' entries</span><span class="small dim">' + esc(d.source) + (d.builtin ? ' · built-in' : ' · custom') + '</span></div>' +
        '<div class="row-between" style="justify-content:flex-start;gap:8px"><button class="btn small" onclick="nfViewDictionary(' + d.id + ')">View</button><button class="btn small primary" onclick="nfUseDictionary(' + d.id + ',\'' + esc(d.kind) + '\')">Use in assessment</button></div>' +
        '</div>';
    }).join('');
    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Wordlists</div><h1>Dictionaries</h1><p class="sub">Password dictionaries feed dictionary, spraying, stuffing and hybrid campaigns. Username dictionaries feed enumeration probes. Custom lists can be added at any time.</p></div>' +
      '<div class="page-actions"><button class="btn primary" onclick="nfOpenDictionaryModal()">' + ic('plus') + ' New dictionary</button></div></div>' +
      (data.items.length ? '<div class="dict-grid">' + cards + '</div>' : '<div class="empty"><strong>No dictionaries</strong>Create a password or username dictionary.</div>');
  };
  dictRedraw = draw;
  await draw();
}

function nfUseDictionary(id, kind) {
  if (kind === 'username') openNewAssessmentModal({ target_mode: 'username_dictionary', username_dictionary_id: id, strategy: 'enumeration' });
  else openNewAssessmentModal({ dictionary_id: id });
}

async function nfViewDictionary(id) {
  try {
    const d = await api('/dictionaries/' + id);
    const p = d.patterns || {};
    let patternHtml = '';
    if (d.kind === 'password' && p.total) {
      patternHtml =
        '<div class="form-section-title">Credential pattern analysis</div>' +
        '<div class="kv-grid">' +
          '<div class="kv"><div class="kv-k">Entries</div><div class="kv-v">' + fmtNum(p.total) + '</div></div>' +
          '<div class="kv"><div class="kv-k">Avg length</div><div class="kv-v">' + p.avg_length + '</div></div>' +
          '<div class="kv"><div class="kv-k">Contain digits</div><div class="kv-v">' + pct(p.digit_ratio) + '</div></div>' +
          '<div class="kv"><div class="kv-k">End in a year</div><div class="kv-v">' + pct(p.year_suffix_ratio) + '</div></div>' +
          '<div class="kv"><div class="kv-k">End in a digit</div><div class="kv-v">' + pct(p.trailing_digit_ratio) + '</div></div>' +
          '<div class="kv"><div class="kv-k">Contain symbols</div><div class="kv-v">' + pct(p.symbol_ratio) + '</div></div>' +
          '<div class="kv"><div class="kv-k">Mixed case</div><div class="kv-v">' + pct((p.upper_ratio || 0)) + '</div></div>' +
          '<div class="kv"><div class="kv-k">Max length</div><div class="kv-v">' + p.max_length + '</div></div>' +
        '</div>' +
        '<div class="form-section-title">Top suffixes</div><div class="dict-words">' + Object.entries(p.suffix_distribution || {}).map(([k, v]) => '<span class="word-chip">' + esc(k) + ' × ' + v + '</span>').join('') + '</div>' +
        '<div class="form-section-title">Length distribution</div><div class="bar-list">' + Object.entries(p.length_histogram || {}).map(([k, v]) => '<div class="bar-row"><div class="bar-label">' + esc(k) + ' chars</div><div class="bar-track"><div class="bar-fill" style="width:' + (v / Math.max(1, p.total) * 100).toFixed(1) + '%;background:var(--cyan)"></div></div><div class="bar-value">' + v + '</div></div>').join('') + '</div>';
    }
    const mutations = (d.mutations_sample || []).length
      ? '<div class="form-section-title">Mutation examples</div>' + d.mutations_sample.map((m) => '<div class="small muted" style="margin-bottom:6px"><span class="mono" style="color:var(--text)">' + esc(m.word) + '</span> → ' + m.variants.map((v) => '<span class="word-chip">' + esc(v.password) + ' <span class="dim">' + esc(v.pattern) + '</span></span>').join(' ') + '</div>').join('')
      : '';
    const html =
      '<div class="modal-head"><div><h2 class="modal-title">' + esc(d.name) + '</h2><div class="modal-sub">' + esc(d.kind) + ' dictionary · ' + fmtNum(d.words_count) + ' entries · ' + esc(d.source) + (d.builtin ? ' · built-in' : ' · custom') + '</div></div><button class="modal-close" onclick="nfCloseModal()">×</button></div>' +
      '<p class="sub" style="margin-bottom:12px">' + esc(d.description) + '</p>' +
      '<div class="form-section-title">' + (d.kind === 'username' ? 'Usernames' : 'Passwords') + '</div>' +
      '<div class="word-cloud">' + (d.words || []).map((w) => '<span class="word-chip">' + esc(w) + '</span>').join('') + '</div>' +
      patternHtml + mutations +
      '<div class="modal-foot"><button class="btn" onclick="nfCloseModal()">Close</button><button class="btn primary" onclick="nfCloseModal();nfUseDictionary(' + d.id + ',\'' + esc(d.kind) + '\')">Use in assessment</button></div>';
    openModal(html, 'wide');
  } catch (e) { toast(e.message, 'error'); }
}

function nfOpenDictionaryModal() {
  const html =
    '<div class="modal-head"><div><h2 class="modal-title">New dictionary</h2><div class="modal-sub">Add your own password wordlist or username list for enumeration.</div></div><button class="modal-close" onclick="nfCloseModal()">×</button></div>' +
    '<div class="form-grid">' +
      '<div class="field"><label for="dc-name">Name</label><input class="input" id="dc-name" maxlength="100" placeholder="Client breach corpus"></div>' +
      '<div class="field"><label for="dc-kind">Kind</label><select class="input" id="dc-kind"><option value="password">password</option><option value="username">username</option></select></div>' +
      '<div class="field full"><label for="dc-desc">Description</label><input class="input" id="dc-desc" maxlength="240" placeholder="Where the list comes from and what it is for"></div>' +
      '<div class="field full"><label for="dc-text">Entries (one per line)</label><textarea class="input" id="dc-text" style="min-height:150px" placeholder="welcome2026&#10;insta_queen&#10;photo.lover"></textarea></div>' +
    '</div>' +
    '<div class="modal-foot"><button class="btn" onclick="nfCloseModal()">Cancel</button><button class="btn primary" onclick="nfCreateDictionary()">Create dictionary</button></div>';
  openModal(html);
}

async function nfCreateDictionary() {
  const val = (id) => { const el = $('#' + id); return el ? el.value : ''; };
  const body = {
    name: val('dc-name').trim(),
    kind: val('dc-kind'),
    description: val('dc-desc').trim(),
    text: val('dc-text'),
    source: 'custom',
  };
  if (!body.name) { toast('A name is required.', 'error'); return; }
  if (!body.text.trim()) { toast('Enter at least one entry.', 'error'); return; }
  try {
    const d = await post('/dictionaries', body);
    nfCloseModal();
    toast('Dictionary created: ' + d.name + ' (' + d.words_count + ' entries)', 'success');
    if (typeof dictRedraw === 'function') await dictRedraw();
  } catch (e) { toast(e.message, 'error'); }
}

/* ------------------------------------------------------------------ telemetry */
async function renderTelemetry(root) {
  const draw = async () => {
    if (currentRoute.view !== 'telemetry') return;
    const data = await api('/events?limit=300');
    const items = (data.items || []).filter((e) => !telemetryLevel || e.level === telemetryLevel);
    const rows = items.map((e) => {
      const lvl = ['info', 'success', 'warn', 'critical'].includes(e.level) ? e.level : 'info';
      return '<tr><td class="mono dim nowrap">' + fmtTs(e.created_at) + '</td>' +
        '<td><span class="pill"><span class="feed-dot lvl-' + lvl + '"></span>' + esc(e.level) + '</span></td>' +
        '<td class="mono small muted">' + esc(e.kind) + '</td>' +
        '<td>' + esc(e.message) + '</td>' +
        '<td class="mono small">' + (e.assessment_id ? '<a style="color:var(--cyan)" href="#/assessment/' + e.assessment_id + '">#' + e.assessment_id + '</a>' : '<span class="dim">global</span>') + '</td></tr>';
    }).join('');
    const levelOptions = [['', 'All levels'], ['critical', 'critical'], ['warn', 'warn'], ['success', 'success'], ['info', 'info']]
      .map((o) => '<option value="' + o[0] + '"' + (telemetryLevel === o[0] ? ' selected' : '') + '>' + o[1] + '</option>').join('');
    root.innerHTML =
      '<div class="page-head"><div><div class="eyebrow">Audit trail</div><h1>Telemetry</h1><p class="sub">Engine events, target defense events, MFA challenges, session issues and lab configuration changes. Newest first.</p></div>' +
      '<div class="page-actions"><select class="input" onchange="nfTelemetryFilter(this.value)">' + levelOptions + '</select></div></div>' +
      '<div class="card"><div class="card-head"><div><div class="card-title">Event log</div><div class="card-sub">' + fmtNum(items.length) + ' event(s) shown</div></div></div>' +
      (items.length
        ? '<div class="table-wrap tall"><table class="data"><thead><tr><th>Time</th><th>Level</th><th>Kind</th><th>Message</th><th>Assessment</th></tr></thead><tbody>' + rows + '</tbody></table></div>'
        : '<div class="empty small">No events match this filter.</div>') +
      '</div>';
  };
  telemetryRedraw = draw;
  await draw();
  pollTimers.push(setInterval(() => { draw().catch(() => {}); }, 3500));
}

function nfTelemetryFilter(value) {
  telemetryLevel = value;
  if (typeof telemetryRedraw === 'function') telemetryRedraw().catch(() => {});
}

/* ------------------------------------------------------------------ boot */
async function boot() {
  try {
    META = await api('/meta');
  } catch (e) {
    const root = $('#view');
    if (root) root.innerHTML = '<div class="card"><div class="card-title">Cannot reach the NIGHTFALL API</div><p class="muted">' + esc(e.message || e) + '</p></div>';
    return;
  }
  window.addEventListener('hashchange', () => { render(); });
  await render();
}

boot();
