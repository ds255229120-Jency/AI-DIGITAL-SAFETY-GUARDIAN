/* ============================================================================
   AI Digital Safety Guardian – Web Dashboard (Module 8)
   ----------------------------------------------------------------------------
   Plain JavaScript single-page app. No framework and no build step, so the
   Express server can serve it directly from backend/public.

   Sections:
     1. Helpers (escaping, formatting, DOM)
     2. API client  – every request uses a RELATIVE path like /api/stats/summary
     3. Auth        – sign in / register / sign out
     4. Router      – hash based (#/overview, #/history, ...)
     5. Charts      – small SVG charts with hover tooltips + data tables
     6. Pages       – overview, history, analyse, model, privacy
   ========================================================================== */
'use strict';

/* ------------------------------------------------------------------ 1. Helpers */

/** $(selector) – shorthand for document.querySelector. */
const $ = (sel, root = document) => root.querySelector(sel);

/**
 * esc(value)
 * Escapes text before inserting it into HTML. ALL data coming from the API is
 * passed through this to prevent cross-site scripting (XSS).
 */
function esc(value) {
  return String(value ?? '').replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
}

/** fmtDate(iso) – readable local date + time. */
function fmtDate(iso) {
  const d = new Date(iso);
  return isNaN(d) ? '' : d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' });
}

/** pct(x) – 0.9234 -> "92.3%" (or "–" when missing). */
const pct = (x) => (x === null || x === undefined ? '–' : (x * 100).toFixed(1) + '%');

/** cap(s) – capitalise first letter. */
const cap = (s) => String(s || '').charAt(0).toUpperCase() + String(s || '').slice(1);

const LEVEL_LABEL = { CRITICAL: '⛔ Critical', HIGH: '▲ High', MEDIUM: '● Medium', LOW: '○ Low', SAFE: '✓ Safe' };
/** badge(level) – coloured risk badge with icon + text (never colour alone). */
const badge = (level) => `<span class="badge lvl-${esc(level)}">${esc(LEVEL_LABEL[level] || level)}</span>`;

/** toast(message) – short message at the bottom of the screen. */
function toast(message) {
  const t = $('#toast');
  t.textContent = message;
  t.hidden = false;
  clearTimeout(toast.timer);
  toast.timer = setTimeout(() => (t.hidden = true), 3500);
}

/** loadingHtml(text) / errorHtml(msg) / emptyHtml(msg) – standard UI states. */
const loadingHtml = (text = 'Loading…') => `<div class="state" aria-busy="true"><div class="spinner"></div>${esc(text)}</div>`;
const errorHtml = (msg) => `<div class="state"><p class="error" role="alert">⚠️ ${esc(msg)}</p><button class="btn" data-action="retry">Try again</button></div>`;
const emptyHtml = (msg) => `<div class="state">📭<br />${esc(msg)}</div>`;

/** setBusy(button, busy, text) – shows a spinner inside a button while waiting. */
function setBusy(btn, busy, text) {
  if (!btn) return;
  if (busy) {
    btn.dataset.label = btn.textContent;
    btn.disabled = true;
    btn.innerHTML = `<span class="spinner"></span>${esc(text || 'Please wait…')}`;
  } else {
    btn.disabled = false;
    btn.textContent = btn.dataset.label || btn.textContent;
  }
}

/* ------------------------------------------------------------------ 2. API client */

const TOKEN_KEY = 'guardian.token';
const USER_KEY = 'guardian.user';

/**
 * api(path, options)
 * Calls the backend with a relative path, adds the login token, parses JSON
 * and turns HTTP errors into readable Error messages.
 * A 401 response signs the user out (expired session).
 * @param {string} path - e.g. '/api/threats?page=2'
 * @param {{method?:string, body?:object}} options
 */
async function api(path, { method = 'GET', body } = {}) {
  const token = localStorage.getItem(TOKEN_KEY);
  const ctrl = new AbortController();
  const timer = setTimeout(() => ctrl.abort(), 20000);
  let res;
  try {
    res = await fetch(path, {
      method,
      headers: { ...(body ? { 'Content-Type': 'application/json' } : {}), ...(token ? { Authorization: `Bearer ${token}` } : {}) },
      body: body ? JSON.stringify(body) : undefined,
      signal: ctrl.signal,
    });
  } catch (e) {
    throw new Error(e.name === 'AbortError' ? 'The server took too long to respond.' : 'Cannot reach the server. Check your connection.');
  } finally {
    clearTimeout(timer);
  }
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && token && !path.startsWith('/api/auth/login')) {
    signOut('Your session expired. Please sign in again.');
    throw new Error('Session expired');
  }
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

/* ------------------------------------------------------------------ 3. Auth */

let authMode = 'login';

/** currentUser() – user saved at login, or null. */
function currentUser() {
  try {
    return JSON.parse(localStorage.getItem(USER_KEY));
  } catch {
    return null;
  }
}

/** setAuthMode(mode) – switch between "Sign in" and "Create account" tabs. */
function setAuthMode(mode) {
  authMode = mode;
  $('#tab-login').classList.toggle('active', mode === 'login');
  $('#tab-register').classList.toggle('active', mode === 'register');
  $('#tab-login').setAttribute('aria-selected', mode === 'login');
  $('#tab-register').setAttribute('aria-selected', mode === 'register');
  $('#name-field').hidden = mode !== 'register';
  $('#auth-submit').textContent = mode === 'login' ? 'Sign in' : 'Create account';
  $('#auth-form [name=password]').autocomplete = mode === 'login' ? 'current-password' : 'new-password';
  $('#auth-error').hidden = true;
}

/** handleAuthSubmit(event) – validates the form then calls login/register. */
async function handleAuthSubmit(e) {
  e.preventDefault();
  const form = e.target;
  const errorEl = $('#auth-error');
  const body = { email: form.email.value.trim(), password: form.password.value };
  if (authMode === 'register') body.name = form.name.value.trim();
  const problem =
    !body.email || !body.email.includes('@') ? 'Please enter a valid email.' :
    body.password.length < 8 ? 'Password must be at least 8 characters.' :
    authMode === 'register' && body.name.length < 2 ? 'Please enter your name.' : '';
  if (problem) {
    errorEl.textContent = problem;
    errorEl.hidden = false;
    return;
  }
  const btn = $('#auth-submit');
  setBusy(btn, true, authMode === 'login' ? 'Signing in…' : 'Creating account…');
  errorEl.hidden = true;
  try {
    const data = await api(`/api/auth/${authMode === 'login' ? 'login' : 'register'}`, { method: 'POST', body });
    localStorage.setItem(TOKEN_KEY, data.token);
    localStorage.setItem(USER_KEY, JSON.stringify(data.user));
    form.reset();
    location.hash = '#/overview';
    render();
  } catch (err) {
    errorEl.textContent = err.message;
    errorEl.hidden = false;
  } finally {
    setBusy(btn, false);
  }
}

/** signOut(message) – forget the token and show the sign-in screen. */
function signOut(message) {
  localStorage.removeItem(TOKEN_KEY);
  localStorage.removeItem(USER_KEY);
  location.hash = '#/login';
  render();
  if (message) toast(message);
}

/* ------------------------------------------------------------------ 4. Router */

const PAGES = { overview: pageOverview, history: pageHistory, analyze: pageAnalyze, model: pageModel, privacy: pagePrivacy };
const PUBLIC_PAGES = ['analyze', 'model'];

/**
 * render()
 * Reads the current #/route, decides between login screen and app shell and
 * draws the requested page.
 */
function render() {
  const route = (location.hash.replace(/^#\/?/, '') || 'overview').split('?')[0];
  const user = currentUser();
  const loggedIn = !!localStorage.getItem(TOKEN_KEY);
  const page = PAGES[route] ? route : 'overview';
  document.querySelectorAll('.drawer, .drawer-bg').forEach((el) => el.remove()); // close open panels
  hideTip();

  if (!loggedIn && !PUBLIC_PAGES.includes(route)) {
    $('#auth-view').hidden = false;
    $('#app-view').hidden = true;
    return;
  }
  $('#auth-view').hidden = true;
  $('#app-view').hidden = false;
  $('#user-name').textContent = user ? user.name : '';
  $('#logout-btn').textContent = loggedIn ? 'Sign out' : 'Sign in';
  document.querySelectorAll('.sidebar a').forEach((a) => {
    a.classList.toggle('active', a.dataset.route === page);
    a.hidden = !loggedIn && !PUBLIC_PAGES.includes(a.dataset.route);
  });
  $('#sidebar').classList.remove('open');
  const main = $('#main');
  main.innerHTML = '';
  PAGES[page](main);
  main.focus({ preventScroll: true });
}

/* ------------------------------------------------------------------ 5. Charts */

/**
 * showTip(event, html) / hideTip()
 * Positions the shared tooltip next to the mouse / finger.
 */
function showTip(e, text) {
  const tip = $('#tooltip');
  tip.textContent = text;
  tip.hidden = false;
  const x = Math.min(e.clientX + 12, window.innerWidth - tip.offsetWidth - 8);
  tip.style.left = x + 'px';
  tip.style.top = e.clientY - 36 + 'px';
}
function hideTip() {
  $('#tooltip').hidden = true;
}

/** bindTips(container) – wires hover tooltips for every element with data-tip. */
function bindTips(container) {
  container.querySelectorAll('[data-tip]').forEach((el) => {
    el.addEventListener('mousemove', (e) => showTip(e, el.dataset.tip));
    el.addEventListener('mouseleave', hideTip);
    el.addEventListener('touchstart', (e) => showTip(e.touches[0], el.dataset.tip), { passive: true });
  });
}

/** niceMax(n) – axis maximum split into 4 whole-number steps (1, 2, 5, 10 × 10^k). */
function niceMax(n) {
  const raw = Math.max(1, n / 4);
  const pow = Math.pow(10, Math.floor(Math.log10(raw)));
  const step = [1, 2, 5, 10].map((s) => s * pow).find((v) => v >= raw);
  return step * 4;
}

/**
 * columnChart(points, {labelEvery, tip})
 * Single-series vertical bar chart (used for daily and monthly counts).
 * @param {Array<{label:string, value:number}>} points
 * @returns {string} SVG markup
 */
function columnChart(points, { labelEvery = 1, tip = (p) => `${p.label}: ${p.value}` } = {}) {
  const W = 640, H = 220, L = 32, B = 26, T = 10;
  const max = niceMax(Math.max(...points.map((p) => p.value), 1));
  const plotW = W - L - 4, plotH = H - B - T;
  const slot = plotW / points.length;
  const bw = Math.max(2, Math.min(28, slot - 2)); // 2px gap between bars
  let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Bar chart">`;
  for (let i = 0; i <= 4; i++) {
    const y = T + plotH - (plotH * i) / 4;
    s += `<line class="gridline" x1="${L}" x2="${W}" y1="${y}" y2="${y}"/><text class="lbl" x="${L - 6}" y="${y + 4}" text-anchor="end">${Math.round((max * i) / 4)}</text>`;
  }
  points.forEach((p, i) => {
    const h = (p.value / max) * plotH;
    const x = L + i * slot + (slot - bw) / 2;
    const y = T + plotH - h;
    const r = Math.min(4, bw / 2, h / 2);
    if (h > 0) {
      // rounded top, square baseline
      s += `<path class="bar" d="M${x},${T + plotH} V${y + r} Q${x},${y} ${x + r},${y} H${x + bw - r} Q${x + bw},${y} ${x + bw},${y + r} V${T + plotH} Z"/>`;
    }
    s += `<rect class="hit" x="${L + i * slot}" y="${T}" width="${slot}" height="${plotH}" data-tip="${esc(tip(p))}"/>`;
    if (i % labelEvery === 0) s += `<text class="lbl" x="${x + bw / 2}" y="${H - 8}" text-anchor="middle">${esc(p.short || p.label)}</text>`;
  });
  return s + '</svg>';
}

/**
 * barList(rows, {classFor})
 * Horizontal bars with the category name and value written next to each bar
 * (direct labels, so colour is never the only cue).
 * @param {Array<{label:string, value:number, cls?:string}>} rows
 */
function barList(rows) {
  const W = 640, rowH = 30, labelW = 150;
  const max = Math.max(...rows.map((r) => r.value), 1);
  const H = rows.length * rowH;
  let s = `<svg viewBox="0 0 ${W} ${H}" role="img" aria-label="Horizontal bar chart">`;
  rows.forEach((r, i) => {
    const y = i * rowH;
    const w = Math.max(r.value ? 3 : 0, ((W - labelW - 50) * r.value) / max);
    s += `<text class="lbl big" x="0" y="${y + 20}">${esc(r.label)}</text>`;
    s += `<rect class="${r.cls || 'bar'}" x="${labelW}" y="${y + 6}" width="${w}" height="18" rx="4"/>`;
    s += `<text class="val big" x="${labelW + w + 6}" y="${y + 20}">${r.value}</text>`;
    s += `<rect class="hit" x="0" y="${y}" width="${W}" height="${rowH}" data-tip="${esc(`${r.label}: ${r.value}`)}"/>`;
  });
  return s + '</svg>';
}

/** dataTable(headers, rows) – collapsible accessible table behind each chart. */
function dataTable(headers, rows) {
  return `<details class="data-table"><summary>Show data table</summary><div class="table-wrap"><table><thead><tr>${headers
    .map((h, i) => `<th class="${i ? 'num' : ''}">${esc(h)}</th>`)
    .join('')}</tr></thead><tbody>${rows.map((r) => `<tr>${r.map((c, i) => `<td class="${i ? 'num' : ''}">${esc(c)}</td>`).join('')}</tr>`).join('')}</tbody></table></div></details>`;
}

/* ------------------------------------------------------------------ 6. Pages */

/**
 * pageOverview(main)
 * Stat tiles + daily / monthly charts + category & risk-level distribution.
 */
async function pageOverview(main) {
  main.innerHTML = `
    <div class="page-head"><div><h1>Overview</h1><p class="muted">Threats detected on your devices and synced with your approval.</p></div>
      <label class="small">Period<select id="days"><option value="7">Last 7 days</option><option value="30" selected>Last 30 days</option><option value="90">Last 90 days</option></select></label></div>
    <div id="ov-body"><div class="grid stats">${'<div class="skeleton"></div>'.repeat(4)}</div><div class="grid two"><div class="skeleton"></div><div class="skeleton"></div></div></div>`;
  const load = async () => {
    const body = $('#ov-body');
    const days = $('#days').value;
    try {
      const s = await api(`/api/stats/summary?days=${days}`);
      if (!s.total) {
        body.innerHTML = `<div class="card">${emptyHtml('No threats recorded yet. Install the Android app, turn on protection and sync – or try the "Analyse content" page.')}</div>`;
        return;
      }
      const daily = s.daily.map((d) => ({ label: d.date, short: d.date.slice(8), value: d.count, high: d.high }));
      const monthly = s.monthly.map((m) => ({ label: m.month, short: new Date(m.month + '-01T00:00:00Z').toLocaleString(undefined, { month: 'short', timeZone: 'UTC' }), value: m.count }));
      const levels = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW'].map((l) => ({ label: LEVEL_LABEL[l], value: s.levels[l] || 0, cls: `lvl-${l}` }));
      const cats = Object.entries(s.categories).map(([k, v]) => ({ label: cap(k), value: v }));
      const chans = Object.entries(s.channels).map(([k, v]) => ({ label: k.toUpperCase() === 'SMS' ? 'SMS' : cap(k), value: v }));
      body.innerHTML = `
        <div class="grid stats">
          <div class="card stat"><div class="label">Total threats</div><div class="value">${s.total}</div></div>
          <div class="card stat"><div class="label">Today</div><div class="value">${s.today}</div></div>
          <div class="card stat"><div class="label">This month</div><div class="value">${s.thisMonth}</div></div>
          <div class="card stat"><div class="label">High / critical</div><div class="value">${s.highRisk}</div><div class="small muted">Average risk ${s.averageRisk}/100</div></div>
        </div>
        <div class="grid two">
          <div class="card chart"><h2>Daily detections</h2>${columnChart(daily, { labelEvery: Math.ceil(daily.length / 10), tip: (p) => `${p.label}: ${p.value} threats (${p.high} high/critical)` })}
            ${dataTable(['Date', 'Threats', 'High/critical'], daily.map((d) => [d.label, d.value, d.high]))}</div>
          <div class="card chart"><h2>Monthly detections</h2>${columnChart(monthly, { tip: (p) => `${p.label}: ${p.value} threats` })}
            ${dataTable(['Month', 'Threats'], monthly.map((m) => [m.label, m.value]))}</div>
          <div class="card chart"><h2>Risk-level distribution</h2>${barList(levels)}</div>
          <div class="card chart"><h2>Threat categories</h2>${cats.length ? barList(cats) : emptyHtml('No data')}</div>
          <div class="card chart"><h2>Channels</h2>${chans.length ? barList(chans) : emptyHtml('No data')}</div>
          <div class="card"><h2>Most-seen suspicious domains</h2>${
            s.topDomains.length
              ? `<div class="table-wrap"><table><thead><tr><th>Domain</th><th class="num">Times</th></tr></thead><tbody>${s.topDomains.map((d) => `<tr><td>${esc(d.domain)}</td><td class="num">${d.count}</td></tr>`).join('')}</tbody></table></div>`
              : emptyHtml('No suspicious links yet')
          }
            <p class="small muted">Feedback: ${s.feedback.reviewed} reviewed, ${s.feedback.falsePositives} marked as false positives${s.feedback.falsePositiveRate !== null ? ` (${pct(s.feedback.falsePositiveRate)})` : ''}. Devices: ${s.devices}.</p></div>
        </div>`;
      bindTips(body);
    } catch (e) {
      body.innerHTML = errorHtml(e.message);
      body.querySelector('[data-action=retry]').onclick = load;
    }
  };
  $('#days').onchange = load;
  load();
}

/**
 * pageHistory(main)
 * Filterable, paginated list of detections with a details drawer where the
 * user can give feedback or delete a record.
 */
async function pageHistory(main) {
  main.innerHTML = `
    <div class="page-head"><div><h1>Detection history</h1><p class="muted">Only metadata you approved for sync is stored.</p></div>
      <div><a class="btn small" id="export-btn" href="#">⬇ Export JSON</a></div></div>
    <div class="card">
      <form class="filters" id="filters">
        <label>Search<input name="q" placeholder="domain, app, reason…" /></label>
        <label>Risk level<select name="level"><option value="">All</option><option>CRITICAL</option><option>HIGH</option><option>MEDIUM</option><option>LOW</option></select></label>
        <label>Category<select name="category"><option value="">All</option><option value="fraud">Fraud</option><option value="phishing">Phishing</option><option value="spam">Spam</option><option value="malware">Malware</option></select></label>
        <label>Channel<select name="channel"><option value="">All</option><option value="sms">SMS</option><option value="whatsapp">WhatsApp</option><option value="email">Email</option><option value="notification">Other notification</option><option value="manual">Manual</option><option value="url">URL</option></select></label>
        <button class="btn primary" type="submit">Filter</button>
      </form>
      <div id="hist-body">${loadingHtml()}</div>
    </div>`;
  let page = 1;
  const form = $('#filters');

  const load = async () => {
    const body = $('#hist-body');
    body.innerHTML = loadingHtml();
    const params = new URLSearchParams({ page, limit: 20 });
    for (const k of ['q', 'level', 'category', 'channel']) if (form[k].value) params.set(k, form[k].value);
    try {
      const data = await api(`/api/threats?${params}`);
      if (!data.items.length) {
        body.innerHTML = emptyHtml('No detections match these filters.');
        return;
      }
      body.innerHTML = `<div class="table-wrap"><table><thead><tr><th>When</th><th>Risk</th><th>Category</th><th>Source</th><th>Main reason</th></tr></thead><tbody>
        ${data.items
          .map(
            (t) => `<tr class="clickable" tabindex="0" data-id="${esc(t.id)}"><td>${esc(fmtDate(t.detectedAt))}</td><td>${badge(t.level)} <span class="small muted">${t.riskScore}</span></td>
            <td>${esc(cap(t.category))}</td><td>${esc(t.sourceApp || t.channel)}${t.sender ? `<div class="small muted">${esc(t.sender)}</div>` : ''}</td><td class="small">${esc(t.reasons[0] || '')}</td></tr>`,
          )
          .join('')}</tbody></table></div>
        <div class="pager"><button class="btn small" id="prev" ${page <= 1 ? 'disabled' : ''}>← Previous</button><span class="small muted">Page ${data.page} of ${data.pages} · ${data.total} records</span><button class="btn small" id="next" ${page >= data.pages ? 'disabled' : ''}>Next →</button></div>`;
      $('#prev').onclick = () => { page--; load(); };
      $('#next').onclick = () => { page++; load(); };
      body.querySelectorAll('tr.clickable').forEach((tr) => {
        const open = () => openDrawer(data.items.find((x) => x.id === tr.dataset.id), load);
        tr.onclick = open;
        tr.onkeydown = (e) => e.key === 'Enter' && open();
      });
    } catch (e) {
      body.innerHTML = errorHtml(e.message);
      body.querySelector('[data-action=retry]').onclick = load;
    }
  };
  form.onsubmit = (e) => {
    e.preventDefault();
    page = 1;
    load();
  };
  $('#export-btn').onclick = async (e) => {
    e.preventDefault();
    try {
      const data = await api('/api/threats/export');
      const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
      const a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'guardian-history.json';
      a.click();
      URL.revokeObjectURL(a.href);
    } catch (err) {
      toast(err.message);
    }
  };
  load();
}

/**
 * openDrawer(item, onChange)
 * Side panel with the full explanation of one detection.
 */
function openDrawer(t, onChange) {
  const bg = document.createElement('div');
  bg.className = 'drawer-bg';
  const d = document.createElement('aside');
  d.className = 'drawer';
  d.setAttribute('role', 'dialog');
  d.setAttribute('aria-label', 'Detection details');
  d.innerHTML = `
    <div class="card-head"><h2>Detection details</h2><button class="icon-btn" data-close aria-label="Close">✕</button></div>
    <p>${badge(t.level)} <b>${t.riskScore}/100</b> · ${esc(cap(t.category))}</p>
    <p class="small muted">${esc(fmtDate(t.detectedAt))} · ${esc(t.sourceApp || t.channel)} ${t.sender ? '· ' + esc(t.sender) : ''}</p>
    ${t.snippet ? `<p class="chip">“${esc(t.snippet)}”</p>` : ''}
    <h2>Why it was flagged</h2><ul class="reasons">${t.reasons.map((r) => `<li>${esc(r)}</li>`).join('')}</ul>
    ${t.urls.length ? `<h2>Links</h2><ul class="reasons">${t.urls.map((u) => `<li>${esc(u.domain)} – ${esc(u.label)} (${Math.round(u.score * 100)}%)</li>`).join('')}</ul>` : ''}
    <p class="small muted">Your feedback: <b>${esc(t.feedback ? t.feedback.replace('_', ' ') : 'none')}</b></p>
    <div class="actions">
      <button class="btn" data-fb="confirmed">👍 Correct – it was a threat</button>
      <button class="btn" data-fb="false_positive">👎 False alarm</button>
      <button class="btn danger" data-delete>🗑 Delete</button>
    </div>`;
  const close = () => {
    bg.remove();
    d.remove();
  };
  bg.onclick = close;
  d.querySelector('[data-close]').onclick = close;
  document.addEventListener('keydown', function esc_(e) {
    if (e.key === 'Escape') {
      close();
      document.removeEventListener('keydown', esc_);
    }
  });
  d.querySelectorAll('[data-fb]').forEach((b) => {
    b.onclick = async () => {
      setBusy(b, true, 'Saving…');
      try {
        await api(`/api/threats/${t.id}`, { method: 'PATCH', body: { feedback: b.dataset.fb } });
        toast('Thanks – feedback saved.');
        close();
        onChange();
      } catch (e) {
        toast(e.message);
        setBusy(b, false);
      }
    };
  });
  d.querySelector('[data-delete]').onclick = async (e) => {
    const b = e.currentTarget;
    if (b.dataset.confirm !== '1') {
      b.dataset.confirm = '1';
      b.textContent = 'Click again to confirm delete';
      return;
    }
    setBusy(b, true, 'Deleting…');
    try {
      await api(`/api/threats/${t.id}`, { method: 'DELETE' });
      toast('Record deleted.');
      close();
      onChange();
    } catch (err) {
      toast(err.message);
      setBusy(b, false);
    }
  };
  document.body.append(bg, d);
  d.querySelector('[data-close]').focus();
}

/** scoreRing(score, level) – circular gauge for the 0..100 risk score. */
function scoreRing(score, level) {
  const r = 34, c = 2 * Math.PI * r;
  return `<svg class="score-ring" viewBox="0 0 84 84" role="img" aria-label="Risk score ${score} of 100">
    <circle cx="42" cy="42" r="${r}" fill="none" stroke="var(--border)" stroke-width="8"/>
    <circle class="ring ring-${esc(level)}" cx="42" cy="42" r="${r}" fill="none" stroke-width="8" stroke-linecap="round"
      stroke-dasharray="${(c * score) / 100} ${c}" transform="rotate(-90 42 42)"/>
    <text x="42" y="50" text-anchor="middle">${score}</text></svg>`;
}

/**
 * renderResult(result)
 * Explainable result card: score, level, reasons, recommendations and the
 * contribution of each detector (linguistic, classifier, URL, email, context).
 */
function renderResult(r) {
  const comp = r.components;
  return `
    <div class="result-head">${scoreRing(r.riskScore, r.level)}
      <div><div>${badge(r.level)} <b>${esc(cap(r.category))}</b></div>
      <div class="small muted">Risk score ${r.riskScore}/100 · analysed in ${r.latencyMs} ms · engine v${esc(r.engineVersion)}</div></div></div>
    <h2 class="mt">Why</h2><ul class="reasons">${r.reasons.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    <h2>What to do</h2><ul class="reasons">${r.recommendations.map((x) => `<li>${esc(x)}</li>`).join('')}</ul>
    ${r.urls.length ? `<h2>Links found</h2><div class="table-wrap"><table><thead><tr><th>Domain</th><th>Verdict</th><th class="num">Score</th></tr></thead><tbody>${r.urls.map((u) => `<tr><td>${esc(u.domain)}</td><td>${esc(cap(u.label))}</td><td class="num">${Math.round(u.score * 100)}%</td></tr>`).join('')}</tbody></table></div>` : ''}
    <h2 class="mt">Detector signals</h2>
    <div class="components">
      ${[['NLP patterns', comp.linguistic], ['ML classifier', comp.classifier], ['URL model', comp.url], ['Email checks', comp.email], ['Sender context', comp.context]]
        .map(([k, v]) => `<div class="component"><span class="small muted">${k}</span><b>${Math.round(v * 100)}%</b></div>`).join('')}
    </div>
    <p class="small muted">ML classifier prediction: <b>${esc(r.classifier.label)}</b> (${Object.entries(r.classifier.probabilities).map(([k, v]) => `${esc(k)} ${pct(v)}`).join(' · ')})</p>`;
}

/**
 * pageAnalyze(main)
 * Manual checker for messages, e-mails and URLs (works without an account).
 */
function pageAnalyze(main) {
  const loggedIn = !!localStorage.getItem(TOKEN_KEY);
  main.innerHTML = `
    <div class="page-head"><div><h1>Analyse content</h1><p class="muted">Paste a suspicious message, e-mail or link to get an explainable risk assessment.</p></div></div>
    <div class="grid two">
      <form class="card" id="an-form" novalidate>
        <label>Type<select name="channel" id="an-channel">
          <option value="sms">SMS / text message</option><option value="whatsapp">WhatsApp / chat message</option>
          <option value="email">E-mail</option><option value="url">Single link (URL)</option></select></label>
        <div id="f-sender"><label>Sender (optional)<input name="sender" placeholder="+91 98765 43210 or VM-HDFCBK" /></label></div>
        <div id="f-email" hidden>
          <label>From<input name="from" placeholder='"PayPal" &lt;service@paypa1.com&gt;' /></label>
          <label>Reply-To (optional)<input name="replyTo" /></label>
          <label>Subject<input name="subject" /></label>
          <label>Attachment names (comma separated, optional)<input name="attachments" placeholder="invoice.pdf.exe" /></label>
        </div>
        <div id="f-url" hidden><label>URL<input name="url" placeholder="http://example-login.xyz/verify" /></label></div>
        <div id="f-text"><label><span id="text-label">Message text</span><textarea name="text" maxlength="20000" placeholder="Paste the message here…"></textarea></label></div>
        ${loggedIn ? '<label class="checkbox"><input type="checkbox" name="save" checked /> Save to my history if it is a threat</label>' : '<p class="small muted">Sign in to save results to your history.</p>'}
        <p class="error" id="an-error" role="alert" hidden></p>
        <div class="filters"><button class="btn primary" type="submit" id="an-submit">Analyse</button><button class="btn ghost" type="button" id="an-sample">Load an example</button></div>
      </form>
      <div class="card" id="an-result" aria-live="polite">${emptyHtml('The result will appear here.')}</div>
    </div>`;
  const form = $('#an-form');
  const sync = () => {
    const ch = form.channel.value;
    $('#f-email').hidden = ch !== 'email';
    $('#f-url').hidden = ch !== 'url';
    $('#f-text').hidden = ch === 'url';
    $('#f-sender').hidden = ch === 'email' || ch === 'url';
    $('#text-label').textContent = ch === 'email' ? 'E-mail body' : 'Message text';
  };
  form.channel.onchange = sync;
  const samples = [
    { channel: 'sms', sender: '+919812345678', text: 'Dear customer, your SBI account will be blocked today. Update your KYC immediately: http://sbi-kyc-verify.xyz/login' },
    { channel: 'whatsapp', sender: '+447700900123', text: 'Hi Mum, I lost my phone, this is my new number. Can you send me £300 urgently? I will explain later' },
    { channel: 'email', from: '"PayPal Service" <service@paypa1-support.com>', replyTo: 'help@gmail.com', subject: 'Action required: your account is limited', text: 'Dear customer, we noticed unusual activity. Verify your information within 24 hours: https://paypa1-support.com/signin', attachments: 'statement.html' },
    { channel: 'url', url: 'http://appleid.apple.com.secure-login.info/verify' },
    { channel: 'sms', text: 'Hey, are we still meeting for lunch tomorrow at 1?' },
  ];
  let sampleIndex = 0;
  $('#an-sample').onclick = () => {
    const s = samples[sampleIndex++ % samples.length];
    form.reset();
    for (const [k, v] of Object.entries(s)) if (form[k]) form[k].value = v;
    sync();
  };
  form.onsubmit = async (e) => {
    e.preventDefault();
    const errEl = $('#an-error');
    const ch = form.channel.value;
    const body = { channel: ch };
    if (ch === 'url') body.url = form.url.value.trim();
    else body.text = form.text.value.trim();
    if (ch === 'email') Object.assign(body, { from: form.from.value.trim(), replyTo: form.replyTo.value.trim(), subject: form.subject.value.trim(), attachments: form.attachments.value.split(',').map((x) => x.trim()).filter(Boolean) });
    if (ch === 'sms' || ch === 'whatsapp') body.sender = form.sender.value.trim();
    if (!body.text && !body.url && !body.subject) {
      errEl.textContent = ch === 'url' ? 'Please enter a URL.' : 'Please paste some text to analyse.';
      errEl.hidden = false;
      return;
    }
    errEl.hidden = true;
    body.save = !!(form.save && form.save.checked);
    const btn = $('#an-submit');
    const out = $('#an-result');
    setBusy(btn, true, 'Analysing…');
    out.innerHTML = loadingHtml('Analysing with NLP, ML and threat intelligence…');
    try {
      const data = await api('/api/analyze', { method: 'POST', body });
      out.innerHTML = renderResult(data.result) + (data.savedId ? '<p class="small muted">✓ Saved to your history.</p>' : '');
    } catch (err) {
      out.innerHTML = errorHtml(err.message);
      out.querySelector('[data-action=retry]').onclick = () => form.requestSubmit();
    } finally {
      setBusy(btn, false);
    }
  };
}

/**
 * pageModel(main)
 * Shows the evaluation produced by `npm run train` (ml/evaluate.js):
 * comparison of individual detectors vs. the combined fusion.
 */
async function pageModel(main) {
  main.innerHTML = `<div class="page-head"><div><h1>Model performance</h1><p class="muted">Evaluation of each detector and of the combined Adaptive Risk Fusion on held-out test data.</p></div></div><div id="m-body">${loadingHtml()}</div>`;
  const body = $('#m-body');
  const load = async () => {
    body.innerHTML = loadingHtml();
    try {
      const d = await api('/api/model/metrics');
      const m = d.metrics;
      if (!m) {
        body.innerHTML = `<div class="card">${emptyHtml('No evaluation yet. Run "npm run train" in the backend folder.')}</div>`;
        return;
      }
      const t = d.config.thresholds;
      body.innerHTML = `
        <div class="grid stats">
          <div class="card stat"><div class="label">Fusion F1-score</div><div class="value">${pct(m.comparison.at(-1).f1)}</div></div>
          <div class="card stat"><div class="label">False positive rate</div><div class="value">${pct(m.comparison.at(-1).fpr)}</div></div>
          <div class="card stat"><div class="label">Mean latency</div><div class="value">${m.latency.meanMs} ms</div><div class="small muted">p95 ${m.latency.p95Ms} ms</div></div>
          <div class="card stat"><div class="label">Model size</div><div class="value">${m.memory.modelSizeKB} KB</div><div class="small muted">Heap ${m.memory.heapUsedMB} MB</div></div>
        </div>
        <div class="card"><h2>Detector comparison (test set: ${m.dataset.test} items, ${m.dataset.positivesInTest} threats)</h2>
          <div class="table-wrap"><table><thead><tr><th>Model</th><th class="num">Accuracy</th><th class="num">Precision</th><th class="num">Recall</th><th class="num">F1</th><th class="num">FPR</th><th class="num">PR-AUC</th></tr></thead><tbody>
          ${m.comparison.map((c) => `<tr><td>${esc(c.model)}</td><td class="num">${pct(c.accuracy)}</td><td class="num">${pct(c.precision)}</td><td class="num">${pct(c.recall)}</td><td class="num"><b>${pct(c.f1)}</b></td><td class="num">${pct(c.fpr)}</td><td class="num">${pct(c.prAuc)}</td></tr>`).join('')}
          </tbody></table></div>
          <p class="small muted">⚠️ ${esc(m.dataset.note)} Evaluated ${esc(fmtDate(m.evaluatedAt))}.</p></div>
        <div class="grid two mt">
          <div class="card"><h2>Alert thresholds (validation-optimised)</h2>
            <p>Alert when risk ≥ <b>${Math.round(d.config.alertThreshold * 100)}</b></p>
            <p>${badge('LOW')} ≥ ${Math.round(t.low * 100)} · ${badge('MEDIUM')} ≥ ${Math.round(t.medium * 100)} · ${badge('HIGH')} ≥ ${Math.round(t.high * 100)} · ${badge('CRITICAL')} ≥ ${Math.round(t.critical * 100)}</p>
            <h2>Detector weights</h2><div class="components">${Object.entries(d.config.weights).map(([k, v]) => `<div class="component"><span class="small muted">${esc(cap(k))}</span><b>${v}</b></div>`).join('')}</div></div>
          <div class="card"><h2>Components</h2>
            <p><b>Classifier:</b> ${d.classifier ? `${esc(d.classifier.type)} · classes ${esc(d.classifier.classes.join(', '))} · ${d.classifier.vocabulary} tokens · trained on ${d.classifier.trainedOn} messages (${esc((d.classifier.sources || []).join(', '))})` : 'not trained'}</p>
            <p><b>Threat intelligence:</b> local blocklist (${d.threatIntel.localBlocklist} entries) · Google Safe Browsing ${d.threatIntel.googleSafeBrowsing ? '✓ on' : '✗ off'} · URLhaus ${d.threatIntel.urlhaus ? '✓ on' : '✗ off'}</p>
            <p><b>By channel (fusion):</b> messages F1 ${pct(m.byChannel.message.f1)}, URLs F1 ${pct(m.byChannel.url.f1)}</p>
            <p class="small muted">Engine v${esc(d.engineVersion)}</p></div>
        </div>`;
    } catch (e) {
      body.innerHTML = errorHtml(e.message);
      body.querySelector('[data-action=retry]').onclick = load;
    }
  };
  load();
}

/**
 * pagePrivacy(main)
 * Module 9 – devices, sync / snippet / retention settings, password change,
 * delete history, delete account.
 */
async function pagePrivacy(main) {
  main.innerHTML = `<div class="page-head"><div><h1>Devices &amp; privacy</h1><p class="muted">Control what is stored and for how long.</p></div></div><div id="p-body">${loadingHtml()}</div>`;
  const body = $('#p-body');
  const load = async () => {
    body.innerHTML = loadingHtml();
    try {
      const [{ user }, { devices }] = await Promise.all([api('/api/auth/me'), api('/api/devices')]);
      localStorage.setItem(USER_KEY, JSON.stringify(user));
      const s = user.settings || {};
      body.innerHTML = `
        <div class="grid two">
          <form class="card" id="settings-form">
            <h2>Privacy settings</h2>
            <label>Name<input name="name" value="${esc(user.name)}" maxlength="80" /></label>
            <label class="checkbox"><input type="checkbox" name="syncEnabled" ${s.syncEnabled !== false ? 'checked' : ''}/> <span>Allow my phone to sync detected threats to this dashboard<br /><span class="small muted">Analysis always happens on the phone. Only threat metadata (risk, category, reasons, link domains) is uploaded.</span></span></label>
            <label class="checkbox"><input type="checkbox" name="shareSnippets" ${s.shareSnippets ? 'checked' : ''}/> <span>Also store a short redacted snippet of the message<br /><span class="small muted">Codes, numbers, e-mails and amounts are masked.</span></span></label>
            <label>Keep history for<select name="retentionDays">${[7, 30, 90, 180, 365].map((d) => `<option value="${d}" ${s.retentionDays === d ? 'selected' : ''}>${d} days</option>`).join('')}</select></label>
            <button class="btn primary" type="submit">Save settings</button>
          </form>
          <div class="card"><h2>Registered devices</h2>
            ${devices.length ? `<div class="table-wrap"><table><thead><tr><th>Device</th><th>Last sync</th><th></th></tr></thead><tbody>${devices.map((d) => `<tr><td>${esc(d.name)}<div class="small muted">${esc(d.platform)} ${esc(d.osVersion)} · app ${esc(d.appVersion || '?')} · monitoring ${d.monitoring ? 'on' : 'off'}</div></td><td class="small">${esc(d.lastSyncAt ? fmtDate(d.lastSyncAt) : 'never')}</td><td><button class="btn small danger" data-dev="${esc(d.id)}">Remove</button></td></tr>`).join('')}</tbody></table></div>` : emptyHtml('No devices yet. Sign in on the Android app to register it.')}
          </div>
          <form class="card" id="pw-form"><h2>Change password</h2>
            <label>Current password<input type="password" name="currentPassword" autocomplete="current-password" required /></label>
            <label>New password (min. 8 characters)<input type="password" name="newPassword" autocomplete="new-password" minlength="8" required /></label>
            <button class="btn" type="submit">Change password</button></form>
          <div class="card"><h2>Your data</h2>
            <p class="small muted">Download everything stored about you, or delete it permanently.</p>
            <div class="filters"><a class="btn" href="#/history">⬇ Export (on History page)</a>
            <button class="btn danger" id="del-history">Delete all history</button>
            <button class="btn danger" id="del-account">Delete my account</button></div></div>
        </div>`;

      $('#settings-form').onsubmit = async (e) => {
        e.preventDefault();
        const f = e.target;
        const btn = f.querySelector('button');
        setBusy(btn, true, 'Saving…');
        try {
          const { user: u } = await api('/api/auth/me', { method: 'PATCH', body: { name: f.name.value, settings: { syncEnabled: f.syncEnabled.checked, shareSnippets: f.shareSnippets.checked, retentionDays: Number(f.retentionDays.value) } } });
          localStorage.setItem(USER_KEY, JSON.stringify(u));
          $('#user-name').textContent = u.name;
          toast('Settings saved.');
        } catch (err) {
          toast(err.message);
        } finally {
          setBusy(btn, false);
        }
      };
      $('#pw-form').onsubmit = async (e) => {
        e.preventDefault();
        const f = e.target;
        if (f.newPassword.value.length < 8) return toast('New password must be at least 8 characters.');
        const btn = f.querySelector('button');
        setBusy(btn, true, 'Saving…');
        try {
          await api('/api/auth/change-password', { method: 'POST', body: { currentPassword: f.currentPassword.value, newPassword: f.newPassword.value } });
          f.reset();
          toast('Password changed.');
        } catch (err) {
          toast(err.message);
        } finally {
          setBusy(btn, false);
        }
      };
      body.querySelectorAll('[data-dev]').forEach((b) => {
        b.onclick = async () => {
          setBusy(b, true, '…');
          try {
            await api(`/api/devices/${b.dataset.dev}`, { method: 'DELETE' });
            toast('Device removed.');
            load();
          } catch (err) {
            toast(err.message);
            setBusy(b, false);
          }
        };
      });
      /** confirmTwice(button, action) – destructive buttons need a second click. */
      const confirmTwice = (btn, action) => {
        btn.onclick = async () => {
          if (btn.dataset.confirm !== '1') {
            btn.dataset.confirm = '1';
            btn.textContent = 'Click again to confirm';
            return;
          }
          setBusy(btn, true, 'Deleting…');
          try {
            await action();
          } catch (err) {
            toast(err.message);
            setBusy(btn, false);
          }
        };
      };
      confirmTwice($('#del-history'), async () => {
        const r = await api('/api/threats', { method: 'DELETE' });
        toast(`Deleted ${r.deleted} records.`);
        load();
      });
      confirmTwice($('#del-account'), async () => {
        await api('/api/auth/me', { method: 'DELETE' });
        signOut('Your account and all data were deleted.');
      });
    } catch (e) {
      body.innerHTML = errorHtml(e.message);
      body.querySelector('[data-action=retry]').onclick = load;
    }
  };
  load();
}

/* ------------------------------------------------------------------ Start-up */

/** init() – wires global events and draws the first page. */
function init() {
  $('#tab-login').onclick = () => setAuthMode('login');
  $('#tab-register').onclick = () => setAuthMode('register');
  $('#auth-form').onsubmit = handleAuthSubmit;
  $('#logout-btn').onclick = () => (localStorage.getItem(TOKEN_KEY) ? signOut('Signed out.') : ((location.hash = '#/login'), render()));
  $('#menu-btn').onclick = () => {
    const open = $('#sidebar').classList.toggle('open');
    $('#menu-btn').setAttribute('aria-expanded', open);
  };
  window.addEventListener('hashchange', render);
  render();
}

init();
