/* ISP Monitor Pro - shared client library.
   Everything dynamic goes through esc() / data-attributes: no user-controlled text is ever
   concatenated into HTML or inline handlers. */
'use strict';

const $ = (sel, root = document) => root.querySelector(sel);
const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

function esc(v) {
  return String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

const CSRF = (document.querySelector('meta[name="csrf-token"]') || {}).content || '';

class ApiError extends Error {
  constructor(msg, status, data) { super(msg); this.status = status; this.data = data || {}; }
}

/** JSON fetch with CSRF header. Throws ApiError with the server's message. */
async function api(url, opts = {}) {
  const o = { method: opts.method || 'GET', headers: { 'X-CSRF-Token': CSRF }, credentials: 'same-origin' };
  const activePanel = document.documentElement.dataset.panel;
  if (activePanel && activePanel !== '*') o.headers['X-Panel'] = activePanel;
  if (opts.body !== undefined) { o.headers['Content-Type'] = 'application/json'; o.body = JSON.stringify(opts.body); }
  let res;
  try { res = await fetch(url, o); }
  catch (e) { throw new ApiError('Cannot reach the server - check the connection', 0); }
  if (res.status === 401) { location.href = '/login?next=' + encodeURIComponent(location.pathname + location.search); throw new ApiError('Signed out', 401); }
  let data = {};
  try { data = await res.json(); } catch (e) { /* non-JSON */ }
  if (!res.ok) throw new ApiError(data.error || `Request failed (${res.status})`, res.status, data);
  return data;
}

// ---------------------------------------------------------------- toasts
function toast(msg, kind = 'info', ms = 3800) {
  let box = $('.toasts');
  if (!box) { box = document.createElement('div'); box.className = 'toasts'; box.setAttribute('role', 'status'); box.setAttribute('aria-live', 'polite'); document.body.appendChild(box); }
  const t = document.createElement('div');
  t.className = 'toast ' + (kind === 'success' ? 'ok' : kind === 'error' ? 'bad' : '');
  t.textContent = msg;
  box.appendChild(t);
  setTimeout(() => t.remove(), ms);
}
const ok = m => toast(m, 'success');
const fail = e => toast(e && e.message ? e.message : String(e), 'error', 6000);

// ---------------------------------------------------------- dialogs
function openModal(id) { const m = document.getElementById(id); if (m) { m.classList.add('open'); m.dataset.prev = document.activeElement ? 'x' : ''; } }
function closeModal(id) { const m = document.getElementById(id); if (m) m.classList.remove('open'); }
document.addEventListener('keydown', e => { if (e.key === 'Escape') $$('.modal.open').forEach(m => { m.classList.remove('open'); m.dispatchEvent(new Event('close')); }); });
document.addEventListener('click', e => {
  if (e.target.classList && e.target.classList.contains('modal')) { e.target.classList.remove('open'); e.target.dispatchEvent(new Event('close')); }
  const closer = e.target.closest('[data-close-modal]');
  if (closer) { const m = closer.closest('.modal'); m.classList.remove('open'); m.dispatchEvent(new Event('close')); }
});

/** Promise-based confirm dialog (replaces window.confirm). */
function confirmDialog(message, { title = 'Please confirm', confirmText = 'Confirm', danger = false } = {}) {
  return new Promise(resolve => {
    const m = document.createElement('div');
    m.className = 'modal open';
    m.innerHTML = `<div class="modal-box sm" role="dialog" aria-modal="true"><div class="modal-head"><h2>${esc(title)}</h2></div>
      <div class="modal-body">${esc(message).replace(/\n/g, '<br>')}</div>
      <div class="modal-foot"><button class="btn" data-r="0">Cancel</button><button class="btn ${danger ? 'solid-danger' : 'primary'}" data-r="1">${esc(confirmText)}</button></div></div>`;
    document.body.appendChild(m);
    const done = v => { m.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = e => { if (e.key === 'Escape') done(false); };
    document.addEventListener('keydown', onKey);
    m.addEventListener('click', e => { if (e.target === m) done(false); const b = e.target.closest('[data-r]'); if (b) done(b.dataset.r === '1'); });
    m.querySelector('[data-r="1"]').focus();
  });
}

/** Promise-based prompt dialog (replaces window.prompt). Resolves to string or null on cancel. */
function promptDialog(message, { title = 'Enter value', confirmText = 'Save', placeholder = '', value = '', maxlength = 48 } = {}) {
  return new Promise(resolve => {
    const m = document.createElement('div');
    m.className = 'modal open';
    m.innerHTML = `<div class="modal-box sm" role="dialog" aria-modal="true"><div class="modal-head"><h2>${esc(title)}</h2></div>
      <div class="modal-body">${message ? `<div class="small muted" style="margin-bottom:8px">${esc(message)}</div>` : ''}<input class="input" data-v maxlength="${maxlength}" placeholder="${esc(placeholder)}" value="${esc(value)}"></div>
      <div class="modal-foot"><button class="btn" data-r="0">Cancel</button><button class="btn primary" data-r="1">${esc(confirmText)}</button></div></div>`;
    document.body.appendChild(m);
    const inp = m.querySelector('[data-v]');
    const done = v => { m.remove(); document.removeEventListener('keydown', onKey); resolve(v); };
    const onKey = e => { if (e.key === 'Escape') done(null); };
    document.addEventListener('keydown', onKey);
    m.addEventListener('click', e => { if (e.target === m) done(null); const b = e.target.closest('[data-r]'); if (b) done(b.dataset.r === '1' ? inp.value.trim() : null); });
    inp.addEventListener('keydown', e => { if (e.key === 'Enter') done(inp.value.trim()); });
    inp.focus();
  });
}

// -------------------------------------------------------------- formatting
const fmt = {
  num: n => (n === null || n === undefined || isNaN(n)) ? '—' : Number(n).toLocaleString(),
  bps(b) {
    if (b === null || b === undefined || isNaN(b)) return '—';
    if (b >= 1e9) return (b / 1e9).toFixed(2) + ' Gbps';
    if (b >= 1e6) return (b / 1e6).toFixed(2) + ' Mbps';
    if (b >= 1e3) return (b / 1e3).toFixed(1) + ' Kbps';
    return Math.round(b) + ' bps';
  },
  mbps: m => (m === null || m === undefined) ? '—' : (m >= 1000 ? (m / 1000).toFixed(2) + ' Gbps' : m.toFixed(2) + ' Mbps'),
  speed: m => !m ? '—' : (m >= 1000 ? (m / 1000) + ' Gbps' : m + ' Mbps'),
  bytes(b) {
    b = Number(b || 0); const u = ['B', 'KB', 'MB', 'GB', 'TB']; let i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(2) : b.toFixed(0)) + ' ' + u[i];
  },
  ms: v => (v === null || v === undefined) ? '—' : v.toFixed(v < 10 ? 1 : 0) + ' ms',
  time: ts => ts ? new Date(ts * 1000).toLocaleString([], { month: 'short', day: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' }) : '—',
  clock: ts => ts ? new Date(ts * 1000).toLocaleTimeString() : '—',
  ago(ts) {
    if (!ts) return 'never';
    const s = Math.max(0, Math.floor(Date.now() / 1000 - ts));
    if (s < 10) return 'just now';
    if (s < 60) return s + 's ago';
    if (s < 3600) return Math.floor(s / 60) + 'm ago';
    if (s < 86400) return Math.floor(s / 3600) + 'h ago';
    return Math.floor(s / 86400) + 'd ago';
  },
  dur(s) {
    s = Math.floor(s || 0); const d = Math.floor(s / 86400), h = Math.floor(s % 86400 / 3600), m = Math.floor(s % 3600 / 60);
    return d ? `${d}d ${h}h` : h ? `${h}h ${m}m` : `${m}m`;
  },
};

const ICON = name => `<svg class="icon sm" aria-hidden="true"><use href="#i-${name}"/></svg>`;

/** state -> badge html. kinds: up | down | warn | info | mute */
function badge(kind, text) { return `<span class="badge ${kind}">${esc(text)}</span>`; }
const STATUS_BADGE = {
  ONLINE: ['up', 'Online'], OFFLINE: ['down', 'Offline'], DISABLED: ['mute', 'Disabled'], PENDING: ['mute', 'Checking'], PAUSED: ['mute', 'Paused'],
  up: ['up', 'Up'], down: ['down', 'Down'], warn: ['warn', 'No traffic'], disabled: ['mute', 'Disabled'],
  UP: ['up', 'Up'], DOWN: ['down', 'Down'], EMPTY: ['warn', 'No ONUs'],
};
function statusBadge(s, label) { const [k, t] = STATUS_BADGE[s] || ['mute', s]; return badge(k, label || t); }

function utilBar(pct) {
  if (pct === null || pct === undefined) return '<span class="muted">—</span>';
  const cls = pct >= 85 ? 'hi' : pct >= 60 ? 'mid' : '';
  return `<span class="bar ${cls}" title="${pct}%"><i style="width:${Math.max(2, Math.min(100, pct))}%"></i></span> <span class="small">${pct < 10 ? pct.toFixed(1) : Math.round(pct)}%</span>`;
}

function sparkline(vals) {
  const nums = vals.filter(v => v !== null && v !== undefined);
  if (!nums.length) return '';
  const max = Math.max(...nums, 1);
  return '<span class="spark">' + vals.map(v => v === null || v === undefined ? '<i class="x" style="height:100%"></i>' : `<i style="height:${Math.max(8, v / max * 100)}%"></i>`).join('') + '</span>';
}

// ------------------------------------------------------------- polling
/** Runs fn now and every ms while the tab is visible. Overlapping runs are skipped. */
function poll(fn, ms) {
  let busy = false, timer = null;
  const run = async () => {
    if (busy || document.hidden) return;
    busy = true;
    try { await fn(); } catch (e) { console.warn(e); } finally { busy = false; }
  };
  timer = setInterval(run, ms);
  document.addEventListener('visibilitychange', () => { if (!document.hidden) run(); });
  run();
  return { run, stop: () => clearInterval(timer) };
}

/** Set a button into a busy state while an async action runs. */
async function busy(btn, fn, label) {
  const old = btn.innerHTML;
  btn.disabled = true;
  btn.innerHTML = `<svg class="icon sm spin"><use href="#i-refresh"/></svg> ${esc(label || 'Working…')}`;
  try { return await fn(); } finally { btn.disabled = false; btn.innerHTML = old; }
}

// ---------------------------------------------------- client-side tables
/** Sortable + paged table helper. cols: [{key, label, sort:(row)=>value, render:(row)=>html, cls}] */
class DataTable {
  constructor(el, cols, opts = {}) {
    this.el = el; this.cols = cols; this.rows = []; this.sortKey = opts.sortKey || null; this.sortDir = opts.sortDir || 1;
    this.pageSize = opts.pageSize || 100; this.page = 0; this.empty = opts.empty || 'Nothing to show'; this.rowClass = opts.rowClass;
    this.onRender = opts.onRender;
    this.el.innerHTML = '<div class="table-wrap"><table class="data"><thead></thead><tbody></tbody></table></div><div class="pager" hidden></div>';
    this.thead = $('thead', el); this.tbody = $('tbody', el); this.pager = $('.pager', el);
    this.thead.addEventListener('click', e => {
      const th = e.target.closest('th[data-key]'); if (!th) return;
      if (this.sortKey === th.dataset.key) this.sortDir *= -1; else { this.sortKey = th.dataset.key; this.sortDir = 1; }
      this.page = 0; this.render();
    });
    this.pager.addEventListener('click', e => {
      const b = e.target.closest('button[data-p]'); if (!b) return;
      this.page += b.dataset.p === 'next' ? 1 : -1; this.render();
    });
  }
  set(rows) { this.rows = rows; const max = Math.max(0, Math.ceil(rows.length / this.pageSize) - 1); if (this.page > max) this.page = max; this.render(); }
  render() {
    let rows = this.rows.slice();
    const c = this.cols.find(c => c.key === this.sortKey);
    if (c && c.sort) {
      rows.sort((a, b) => {
        const x = c.sort(a), y = c.sort(b);
        if (x === y) return 0; if (x === null || x === undefined) return 1; if (y === null || y === undefined) return -1;
        return (typeof x === 'string' ? x.localeCompare(y, undefined, { numeric: true }) : x - y) * this.sortDir;
      });
    }
    this.thead.innerHTML = '<tr>' + this.cols.map(c => {
      const s = c.sort ? ' sortable' : '', arrow = this.sortKey === c.key ? (this.sortDir > 0 ? '↑' : '↓') : '';
      return `<th class="${c.cls || ''}${s}" ${c.sort ? `data-key="${esc(c.key)}"` : ''}>${esc(c.label)}${c.sort ? `<span class="arrow">${arrow}</span>` : ''}</th>`;
    }).join('') + '</tr>';
    const total = rows.length, start = this.page * this.pageSize, slice = rows.slice(start, start + this.pageSize);
    if (!total) {
      this.tbody.innerHTML = `<tr><td colspan="${this.cols.length}"><div class="empty">${this.empty}</div></td></tr>`;
    } else {
      this.tbody.innerHTML = slice.map(r => `<tr class="${this.rowClass ? this.rowClass(r) : ''}">` +
        this.cols.map(c => `<td class="${c.cls || ''}">${c.render(r)}</td>`).join('') + '</tr>').join('');
    }
    if (total > this.pageSize) {
      this.pager.hidden = false;
      const pages = Math.ceil(total / this.pageSize);
      this.pager.innerHTML = `<span>${start + 1}–${Math.min(total, start + this.pageSize)} of ${fmt.num(total)}</span><span class="spacer"></span>` +
        `<button class="btn sm" data-p="prev" ${this.page === 0 ? 'disabled' : ''}>Previous</button><span>Page ${this.page + 1} / ${pages}</span>` +
        `<button class="btn sm" data-p="next" ${this.page >= pages - 1 ? 'disabled' : ''}>Next</button>`;
    } else this.pager.hidden = true;
    if (this.onRender) this.onRender();
  }
}

// ------------------------------------------------------- global chrome
// Master panel switch: applies to every page and every subsequent API call for this session.
const panelSelect = $('#panel-select');
if (panelSelect) panelSelect.addEventListener('change', async () => {
  try {
    await api('/api/panel/select', { method: 'POST', body: { panel: panelSelect.value } });
    location.reload();
  } catch (e) { fail(e); panelSelect.value = document.documentElement.dataset.panel || '*'; }
});

function updateClock() { const el = $('#clock'); if (el) el.textContent = new Date().toLocaleString([], { weekday: 'short', day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit' }); }
setInterval(updateClock, 1000); updateClock();

(function theme() {
  const root = document.documentElement;
  const apply = t => { root.dataset.theme = t; try { localStorage.setItem('ispmon-theme', t); } catch (e) { } };
  document.addEventListener('click', e => {
    if (e.target.closest('#theme-toggle')) apply(root.dataset.theme === 'dark' ? 'light' : 'dark');
    if (e.target.closest('#menu-toggle')) $('.sidebar').classList.toggle('open');
    else if (!e.target.closest('.sidebar')) $('.sidebar') && $('.sidebar').classList.remove('open');
  });
})();

// Sidebar badge: number of critical events in the last 24 h (cheap, every 60 s)
if ($('#nav-events-count')) {
  poll(async () => {
    const r = await api('/api/events?limit=200&level=critical');
    const cutoff = Date.now() / 1000 - 86400, n = r.rows.filter(x => x.ts >= cutoff).length;
    const el = $('#nav-events-count'); el.textContent = n > 99 ? '99+' : n; el.hidden = !n;
  }, 60000);
}
