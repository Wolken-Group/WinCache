'use strict';
/* Copyright (c) 2026 Phillip Steffenhagen / bit-Systemberatung. */
/* WinCache Web-Interface. Alle Texte aus Daten werden per textContent eingefügt (kein innerHTML). */

// ---------------------------------------------------------------------------
// Hilfen
// ---------------------------------------------------------------------------

const SVGNS = 'http://www.w3.org/2000/svg';

function addKids(el, kids) {
  for (const k of kids) {
    if (k == null || k === false) continue;
    if (Array.isArray(k)) addKids(el, k);
    else if (k instanceof Node) el.appendChild(k);
    else el.appendChild(document.createTextNode(String(k)));
  }
}

function h(tag, props, ...kids) {
  const el = document.createElement(tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    if (k === 'class') el.className = v;
    else if (k.startsWith('on') && typeof v === 'function') el.addEventListener(k.slice(2), v);
    else if (k === 'value' || k === 'checked' || k === 'disabled' || k === 'selected') el[k] = v;
    else if (v === true) el.setAttribute(k, '');
    else el.setAttribute(k, v);
  }
  addKids(el, kids);
  return el;
}

function sv(tag, props, ...kids) {
  const el = document.createElementNS(SVGNS, tag);
  for (const [k, v] of Object.entries(props || {})) {
    if (v == null || v === false) continue;
    el.setAttribute(k, v);
  }
  addKids(el, kids);
  return el;
}

function clear(el) {
  while (el.firstChild) el.removeChild(el.firstChild);
  return el;
}

const nf0 = new Intl.NumberFormat('de-DE', { maximumFractionDigits: 0 });
const nf1 = new Intl.NumberFormat('de-DE', { maximumFractionDigits: 1 });
const nf2 = new Intl.NumberFormat('de-DE', { maximumFractionDigits: 2 });

function fmtInt(n) { return nf0.format(Math.round(n || 0)); }

function bytesParts(n) {
  n = Number(n) || 0;
  const units = ['B', 'KB', 'MB', 'GB', 'TB', 'PB'];
  let i = 0;
  while (Math.abs(n) >= 1024 && i < units.length - 1) { n /= 1024; i++; }
  const d = i === 0 ? 0 : Math.abs(n) >= 100 ? 0 : Math.abs(n) >= 10 ? 1 : 2;
  return [new Intl.NumberFormat('de-DE', { maximumFractionDigits: d, minimumFractionDigits: 0 }).format(n), units[i]];
}
function fmtBytes(n) { const [a, b] = bytesParts(n); return a + ' ' + b; }
function fmtRate(n) { return fmtBytes(n) + '/s'; }
function fmtPct(a, b) { return b > 0 ? nf1.format((a / b) * 100) + ' %' : '–'; }
function fmtMs(ms) {
  if (ms == null) return '–';
  return ms >= 1000 ? nf1.format(ms / 1000) + ' s' : fmtInt(ms) + ' ms';
}
const dtf = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', year: 'numeric', hour: '2-digit', minute: '2-digit', second: '2-digit' });
const tf = new Intl.DateTimeFormat('de-DE', { hour: '2-digit', minute: '2-digit' });
const dayf = new Intl.DateTimeFormat('de-DE', { weekday: 'short', day: '2-digit', month: '2-digit' });
const dmhm = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit' });
function fmtDate(sec) { return sec ? dtf.format(new Date(sec * 1000)) : '–'; }
function fmtAgo(sec) {
  if (!sec) return 'nie';
  const d = Math.max(0, Math.round(Date.now() / 1000 - sec));
  if (d < 5) return 'gerade eben';
  if (d < 90) return `vor ${d} s`;
  if (d < 5400) return `vor ${Math.round(d / 60)} Min.`;
  if (d < 172800) return `vor ${Math.round(d / 3600)} Std.`;
  return `vor ${Math.round(d / 86400)} Tagen`;
}
function fmtUptime(sec) {
  const d = Math.max(0, sec);
  if (d < 3600) return `${Math.floor(d / 60)} Min.`;
  if (d < 86400) return `${Math.floor(d / 3600)} Std. ${Math.floor((d % 3600) / 60)} Min.`;
  return `${Math.floor(d / 86400)} Tage ${Math.floor((d % 86400) / 3600)} Std.`;
}

const RANGES = [['1h', '1 Std.'], ['6h', '6 Std.'], ['24h', '24 Std.'], ['7d', '7 Tage'], ['30d', '30 Tage']];
const RANGE_NAMES = { '1h': 'letzte Stunde', '6h': 'letzte 6 Stunden', '24h': 'letzte 24 Stunden', '7d': 'letzte 7 Tage', '30d': 'letzte 30 Tage' };

// ---------------------------------------------------------------------------
// Schnittstelle
// ---------------------------------------------------------------------------

const state = {
  session: null,
  range: '24h',
  page: null,
  settings: null,
};

async function api(method, path, opts) {
  const o = opts || {};
  let qs = '';
  if (o.params) {
    const p = new URLSearchParams();
    for (const [k, v] of Object.entries(o.params)) if (v !== '' && v != null && v !== false) p.set(k, v === true ? '1' : v);
    const s = p.toString();
    if (s) qs = '?' + s;
  }
  const headers = {};
  if (method !== 'GET') { headers['X-WinCache'] = '1'; headers['Content-Type'] = 'application/json'; }
  if (o.poll) headers['X-Poll'] = '1';
  let r;
  try {
    r = await fetch('/api' + path + qs, {
      method, headers, credentials: 'same-origin', cache: 'no-store',
      body: o.body !== undefined ? JSON.stringify(o.body) : undefined,
    });
  } catch (e) {
    const err = new Error('Keine Verbindung zum Server.');
    err.status = 0;
    throw err;
  }
  let data = null;
  try { data = await r.json(); } catch (e) { /* leer */ }
  if (!r.ok) {
    const err = new Error((data && data.error) || `Fehler ${r.status}`);
    err.status = r.status;
    if (r.status === 401 && state.session && state.session.authenticated) {
      state.session.authenticated = false;
      showLogin('Die Sitzung ist abgelaufen. Bitte erneut anmelden.');
    }
    throw err;
  }
  return data;
}

const isAdmin = () => !!(state.session && state.session.role === 'admin');

// ---------------------------------------------------------------------------
// Kleine Oberflächenteile
// ---------------------------------------------------------------------------

function dialogConfirm(title, text, okLabel, danger) {
  return new Promise((resolve) => {
    const dlg = h('dialog', {},
      h('h2', {}, title),
      h('p', {}, text),
      h('div', { class: 'actions' },
        h('button', { class: 'btn', onclick: () => { dlg.close(); resolve(false); } }, 'Abbrechen'),
        h('button', { class: 'btn ' + (danger ? 'danger' : 'primary'), onclick: () => { dlg.close(); resolve(true); } }, okLabel || 'OK')));
    dlg.addEventListener('close', () => { dlg.remove(); resolve(false); });
    document.body.appendChild(dlg);
    dlg.showModal();
  });
}

function message(kind, text) { return h('div', { class: 'msg ' + kind }, text); }

function setMsg(box, kind, text) {
  clear(box);
  if (text) box.appendChild(message(kind, text));
}

function rangeSwitch(onChange) {
  const wrap = h('div', { class: 'seg', role: 'group', 'aria-label': 'Zeitraum' });
  const btns = RANGES.map(([k, label]) => h('button', {
    type: 'button', 'aria-pressed': String(state.range === k),
    onclick: () => { state.range = k; btns.forEach((b, i) => b.setAttribute('aria-pressed', String(RANGES[i][0] === k))); onChange(k); },
  }, label));
  addKids(wrap, btns);
  return wrap;
}

function statusLine(kind, text, extra) {
  return h('div', { class: 'row' }, h('span', { class: 'status ' + kind }, text), extra ? h('span', { class: 'muted small' }, extra) : null);
}

function meter(frac) {
  const f = Math.max(0, Math.min(1, frac || 0));
  const cls = f >= 1 ? 'crit' : f >= 0.95 ? 'serious' : f >= 0.85 ? 'warn' : '';
  const bar = h('i', {});
  bar.style.width = (f * 100).toFixed(1) + '%';
  return h('div', { class: 'meter ' + cls, role: 'meter', 'aria-valuemin': '0', 'aria-valuemax': '100', 'aria-valuenow': String(Math.round(f * 100)) }, bar);
}

function tile(label, value, unit, note) {
  return h('div', { class: 'card tile' },
    h('div', { class: 'label' }, label),
    h('div', { class: 'value num' }, value, unit ? h('small', {}, unit) : null),
    note != null ? h('div', { class: 'note' }, note) : null);
}

/** Tabelle: cols = [{key,label,r,cls,fmt(row)->Node|string,sort}] */
function dataTable(cols, rows, o) {
  const opts = o || {};
  const tr = h('tr', {}, cols.map((c) => {
    const sortable = opts.onSort && c.sort;
    const sorted = !!c.sort && opts.sort === c.sort;
    const th = h('th', {
      class: (c.r ? 'r ' : '') + (sortable ? 'sortable' : ''), scope: 'col',
      'aria-sort': sorted ? (opts.dir === 'asc' ? 'ascending' : 'descending') : null,
      tabindex: sortable ? '0' : null,
      onclick: sortable ? () => opts.onSort(c.sort) : null,
      onkeydown: sortable ? (e) => { if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); opts.onSort(c.sort); } } : null,
    }, c.label, sorted ? (opts.dir === 'asc' ? ' ▲' : ' ▼') : '');
    return th;
  }));
  const body = h('tbody', {});
  if (!rows.length) body.appendChild(h('tr', {}, h('td', { class: 'empty', colspan: String(cols.length) }, opts.empty || 'Keine Daten.')));
  for (const row of rows) {
    body.appendChild(h('tr', {}, cols.map((c) => {
      const v = c.fmt ? c.fmt(row) : row[c.key];
      return h('td', { class: (c.r ? 'r ' : '') + (c.cls || '') }, v);
    })));
  }
  return h('div', { class: 'tablewrap' }, h('table', { class: 'data' }, h('thead', {}, tr), body));
}

function pager(page, total, per, more, onPage) {
  const pages = total != null ? Math.max(1, Math.ceil(total / per)) : null;
  const info = total != null ? `Seite ${page + 1} von ${pages} · ${fmtInt(total)} Einträge` : `Seite ${page + 1}`;
  const hasNext = total != null ? page + 1 < pages : !!more;
  return h('div', { class: 'pager' }, h('span', {}, info),
    h('button', { class: 'btn small', disabled: page <= 0, onclick: () => onPage(page - 1) }, '‹ Zurück'),
    h('button', { class: 'btn small', disabled: !hasNext, onclick: () => onPage(page + 1) }, 'Weiter ›'));
}

function debounce(fn, ms) {
  let t = null;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}

/** Wiederkehrende Aktualisierung; pausiert bei verstecktem Tab. */
function every(page, ms, fn) {
  const t = setInterval(() => { if (!document.hidden) fn(); }, ms);
  page.timers.push(t);
}

// ---------------------------------------------------------------------------
// Diagramme (SVG von Hand)
// ---------------------------------------------------------------------------

function niceStep(raw) {
  if (raw <= 0) return 1;
  const e = Math.pow(10, Math.floor(Math.log10(raw)));
  const f = raw / e;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 2.5 ? 2.5 : f <= 5 ? 5 : 10) * e;
}

function niceAxis(max, intervals, binary) {
  let scale = 1;
  if (binary && max >= 1024) scale = Math.pow(1024, Math.min(5, Math.floor(Math.log(max) / Math.log(1024))));
  const m = (max || 1) / scale;
  const step = niceStep(m / intervals);
  const n = Math.max(1, Math.ceil(m / step - 1e-9));
  const ticks = [];
  for (let i = 0; i <= n; i++) ticks.push(i * step * scale);
  return { top: n * step * scale, ticks };
}

function roundedTop(x, y, w, hgt, r) {
  r = Math.max(0, Math.min(r, w / 2, hgt));
  return `M${x},${y + hgt}V${y + r}Q${x},${y} ${x + r},${y}H${x + w - r}Q${x + w},${y} ${x + w},${y + r}V${y + hgt}Z`;
}

/**
 * kind: 'line' | 'stack'. series: [{key,name,cls,fmt?}]. setData({xs:[sek], step, vals:{key:[Zahl|null]}}).
 * yFmt formatiert Achsenwerte, fmt (je Serie) die Werte im Tooltip.
 */
function createChart(o) {
  const H = o.height || 210;
  const M = { l: 52, r: 14, t: 10, b: 24 };
  const box = h('div', { class: 'chartbox' });
  const legend = o.series.length > 1
    ? h('div', { class: 'legend' }, o.series.map((s) => h('span', {}, h('i', { class: (o.kind === 'stack' ? 'box ' : '') + 'sb' + s.cls }), s.name)))
    : null;
  const wrap = h('div', { class: 'chart', tabindex: '0', role: 'img', 'aria-label': o.label });
  const tip = h('div', { class: 'tip hidden', role: 'status' });
  const tableBox = h('div', { class: 'tablewrap hidden' });
  const toggle = h('button', { class: 'btn small ghost', type: 'button', 'aria-pressed': 'false' }, 'Tabelle');
  let data = null;
  let showTable = false;
  let hover = null;

  toggle.addEventListener('click', () => {
    showTable = !showTable;
    toggle.setAttribute('aria-pressed', String(showTable));
    toggle.textContent = showTable ? 'Diagramm' : 'Tabelle';
    wrap.classList.toggle('hidden', showTable);
    tableBox.classList.toggle('hidden', !showTable);
    if (showTable) drawTable(); else draw();
  });

  function xLabel(sec) {
    if (!data) return '';
    const d = new Date(sec * 1000);
    return data.step >= 3600 * 6 ? dayf.format(d) : data.span > 36 * 3600 ? dmhm.format(d) : tf.format(d);
  }

  function longLabel(sec) {
    const a = new Date(sec * 1000);
    const b = new Date((sec + data.step) * 1000);
    if (data.step >= 86400) return dayf.format(a);
    if (data.step <= 60) return dmhm.format(a);
    return dmhm.format(a) + ' – ' + tf.format(b);
  }

  function drawTable() {
    clear(tableBox);
    if (!data) return;
    const rows = data.xs.map((x, i) => ({ x, i })).reverse().slice(0, 300);
    tableBox.appendChild(dataTable(
      [{ label: 'Zeit', fmt: (r) => longLabel(r.x) }].concat(o.series.map((s) => ({
        label: s.name, r: true, fmt: (r) => { const v = data.vals[s.key][r.i]; return v == null ? '–' : (s.fmt || o.yFmt)(v); },
      }))), rows, {}));
  }

  function draw() {
    clear(wrap);
    if (!data || !data.xs.length) { wrap.appendChild(h('div', { class: 'chart-empty' }, 'Noch keine Daten.')); return; }
    const W = Math.max(280, wrap.clientWidth || wrap.parentNode?.clientWidth || 600);
    const n = data.xs.length;
    const pw = W - M.l - M.r;
    const ph = H - M.t - M.b;
    const stack = o.kind === 'stack';
    let max = 0;
    for (let i = 0; i < n; i++) {
      if (stack) max = Math.max(max, o.series.reduce((a, s) => a + (data.vals[s.key][i] || 0), 0));
      else for (const s of o.series) max = Math.max(max, data.vals[s.key][i] || 0);
    }
    const axis = niceAxis(max, 4, o.binary);
    const X = (i) => stack ? M.l + ((i + 0.5) / n) * pw : M.l + (n > 1 ? (i / (n - 1)) * pw : pw / 2);
    const Y = (v) => M.t + ph - (v / axis.top) * ph;

    const svg = sv('svg', { viewBox: `0 0 ${W} ${H}`, width: W, height: H, 'aria-hidden': 'true' });
    const grid = sv('g', { class: 'grid axis' });
    for (const t of axis.ticks) {
      grid.appendChild(sv('line', { x1: M.l, x2: W - M.r, y1: Y(t), y2: Y(t) }));
      grid.appendChild(sv('text', { x: M.l - 8, y: Y(t) + 4, 'text-anchor': 'end' }, o.yFmt(t)));
    }
    svg.appendChild(grid);
    const ax = sv('g', { class: 'axis' });
    const ticks = Math.max(2, Math.min(7, Math.floor(pw / 90)));
    const seen = new Set();
    for (let k = 0; k < ticks; k++) {
      const i = Math.round((k / (ticks - 1)) * (n - 1));
      if (seen.has(i)) continue;
      seen.add(i);
      ax.appendChild(sv('text', { x: X(i), y: H - 6, 'text-anchor': k === 0 ? 'start' : k === ticks - 1 ? 'end' : 'middle' }, xLabel(data.xs[i])));
    }
    svg.appendChild(ax);
    svg.appendChild(sv('line', { class: 'base', x1: M.l, x2: W - M.r, y1: Y(0), y2: Y(0) }));

    const hl = sv('rect', { class: 'hl hidden', y: M.t, height: ph, width: 1 });
    const cross = sv('line', { class: 'cross hidden', y1: M.t, y2: M.t + ph });
    const dots = o.series.map((s) => sv('circle', { class: 'dot sf' + s.cls + ' hidden', r: 4 }));

    if (stack) {
      const bw = Math.max(1, Math.min(24, pw / n - 2));
      for (let i = 0; i < n; i++) {
        let acc = 0;
        const segs = o.series.map((s) => data.vals[s.key][i] || 0);
        const top = segs.map((v, j) => (v > 0 ? j : -1)).filter((j) => j >= 0).pop();
        o.series.forEach((s, j) => {
          const v = segs[j];
          if (v <= 0) return;
          const y1 = Y(acc + v);
          const y0 = Y(acc);
          const gap = acc > 0 ? 1 : 0;
          const hh = Math.max(1, y0 - y1 - gap);
          const x = X(i) - bw / 2;
          if (j === top) svg.appendChild(sv('path', { class: 'sf' + s.cls, d: roundedTop(x, y1, bw, hh, 4) }));
          else svg.appendChild(sv('rect', { class: 'sf' + s.cls, x, y: y1, width: bw, height: hh }));
          acc += v;
        });
      }
      svg.appendChild(hl);
    } else {
      o.series.forEach((s) => {
        let d = '';
        let pen = false;
        let last = -1;
        for (let i = 0; i < n; i++) {
          const v = data.vals[s.key][i];
          if (v == null) { pen = false; continue; }
          d += (pen ? 'L' : 'M') + X(i).toFixed(1) + ',' + Y(v).toFixed(1);
          pen = true;
          last = i;
        }
        if (!d) return;
        if (o.series.length === 1) {
          const first = data.vals[s.key].findIndex((v) => v != null);
          svg.appendChild(sv('path', { class: 'wash sf' + s.cls, d: d + `L${X(last).toFixed(1)},${Y(0)}L${X(first).toFixed(1)},${Y(0)}Z` }));
        }
        svg.appendChild(sv('path', { class: 'line sl' + s.cls, d }));
        svg.appendChild(sv('circle', { class: 'dot sf' + s.cls, cx: X(last), cy: Y(data.vals[s.key][last]), r: 4 }));
      });
      svg.appendChild(cross);
      dots.forEach((d) => svg.appendChild(d));
    }

    const hit = sv('rect', { class: 'hit', x: M.l, y: M.t, width: pw, height: ph });
    svg.appendChild(hit);
    wrap.appendChild(svg);
    wrap.appendChild(tip);

    function show(i) {
      hover = i;
      const x = X(i);
      if (stack) {
        const bw = Math.max(1, Math.min(24, pw / n - 2));
        hl.setAttribute('x', x - Math.max(bw, pw / n) / 2);
        hl.setAttribute('width', Math.max(bw, pw / n));
        hl.classList.remove('hidden');
      } else {
        cross.setAttribute('x1', x); cross.setAttribute('x2', x);
        cross.classList.remove('hidden');
        o.series.forEach((s, j) => {
          const v = data.vals[s.key][i];
          if (v == null) { dots[j].classList.add('hidden'); return; }
          dots[j].setAttribute('cx', x); dots[j].setAttribute('cy', Y(v));
          dots[j].classList.remove('hidden');
        });
      }
      clear(tip);
      tip.appendChild(h('div', { class: 't' }, longLabel(data.xs[i])));
      let total = 0;
      for (const s of o.series) {
        const v = data.vals[s.key][i];
        total += v || 0;
        tip.appendChild(h('div', { class: 'r' }, h('i', { class: 'sb' + s.cls }), h('span', {}, s.name),
          h('b', {}, v == null ? '–' : (s.fmt || o.yFmt)(v))));
      }
      if (stack && o.total) tip.appendChild(h('div', { class: 'r' }, h('span', {}, o.total.name), h('b', {}, o.total.fmt(total))));
      tip.classList.remove('hidden');
      const tw = tip.offsetWidth;
      const left = x + 14 + tw > W ? x - 14 - tw : x + 14;
      tip.style.left = Math.max(0, left) + 'px';
      tip.style.top = M.t + 'px';
    }
    function hideTip() {
      hover = null;
      tip.classList.add('hidden'); cross.classList.add('hidden'); hl.classList.add('hidden');
      dots.forEach((d) => d.classList.add('hidden'));
    }
    const idxAt = (clientX) => {
      const r = svg.getBoundingClientRect();
      const px = ((clientX - r.left) / r.width) * W;
      const rel = (px - M.l) / pw;
      return Math.max(0, Math.min(n - 1, stack ? Math.floor(rel * n) : Math.round(rel * (n - 1))));
    };
    hit.addEventListener('pointermove', (e) => show(idxAt(e.clientX)));
    hit.addEventListener('pointerleave', hideTip);
    wrap.onkeydown = (e) => {
      if (e.key === 'ArrowLeft') { e.preventDefault(); show(Math.max(0, (hover == null ? n : hover) - 1)); }
      else if (e.key === 'ArrowRight') { e.preventDefault(); show(Math.min(n - 1, (hover == null ? -1 : hover) + 1)); }
      else if (e.key === 'Escape') hideTip();
    };
    wrap.onblur = hideTip;
  }

  addKids(box, [legend, wrap, tableBox]);
  const ro = new ResizeObserver(debounce(() => { if (!showTable && box.isConnected) draw(); }, 80));
  ro.observe(box);
  return {
    el: box,
    toggle,
    setData(d) {
      data = d;
      if (showTable) drawTable(); else draw();
    },
    busy(b) { wrap.classList.toggle('faded', b); },
  };
}

function chartCard(title, sub, chart) {
  return h('section', { class: 'card' },
    h('header', {}, h('h2', {}, title), h('span', { class: 'sub grow' }, sub || ''), chart.toggle),
    chart.el);
}

/** Antwort von /api/series in Diagrammdaten umwandeln */
function seriesData(res, pick) {
  const pts = res.points;
  const vals = {};
  for (const k of Object.keys(pick)) vals[k] = pts.map((p) => pick[k](p, res.step));
  return { xs: pts.map((p) => p.t), step: res.step, span: res.step * pts.length, vals };
}

// ---------------------------------------------------------------------------
// Rahmen: Anmeldung, Kopfzeile, Navigation
// ---------------------------------------------------------------------------

const root = document.getElementById('app');
let current = null; // laufende Seite {timers, ...}

const PAGES = [
  ['uebersicht', 'Übersicht', pageOverview],
  ['clients', 'Clients', pageClients],
  ['hosts', 'Quellen', pageHosts],
  ['cache', 'Cache-Inhalt', pageCache],
  ['anfragen', 'Anfragen', pageRequests],
  ['protokoll', 'Protokoll', pageLog],
  ['einstellungen', 'Einstellungen', pageSettings],
];

function stopPage() {
  if (current) current.timers.forEach(clearInterval);
  current = null;
}

function footer() {
  return h('footer', {},
    h('span', {}, 'WinCache ', state.session ? state.session.version : ''),
    h('span', {}, '© 2026 Phillip Steffenhagen / bit-Systemberatung · Entwickelt mit Claude'));
}

function showLogin(notice) {
  stopPage();
  clear(root);
  const s = state.session || {};
  const user = h('input', { type: 'text', id: 'f-user', autocomplete: 'username', autocapitalize: 'none', spellcheck: 'false', required: true });
  const pw = h('input', { type: 'password', id: 'f-pw', autocomplete: 'current-password', required: true });
  const out = h('div', {});
  const btn = h('button', { class: 'btn primary', type: 'submit' }, 'Anmelden');
  const form = h('form', { class: 'card login-card', novalidate: true },
    h('div', { class: 'row' }, h('img', { src: '/favicon.svg', width: '28', height: '28', alt: '' }), h('h1', {}, 'WinCache')),
    h('p', { class: 'muted' }, s.domain ? `Anmeldung mit Ihrem Konto der Domäne ${s.domain}` : 'Anmeldung'),
    notice ? message('info', notice) : null,
    s.only_https ? message('err', 'Die Anmeldung ist nur über HTTPS erlaubt. Bitte die Adresse mit https:// verwenden.') : null,
    s.no_role ? message('err', `Das Konto ${s.account || ''} hat keinen Zugriff auf WinCache.`) : null,
    h('div', { class: 'field' }, h('label', { class: 'l', for: 'f-user' }, 'Benutzername'), user,
      h('div', { class: 'help' }, 'z. B. m.mustermann, DOMÄNE\\m.mustermann oder m.mustermann@firma.example')),
    h('div', { class: 'field' }, h('label', { class: 'l', for: 'f-pw' }, 'Kennwort'), pw),
    h('div', { class: 'actions' }, btn),
    out);
  form.addEventListener('submit', async (e) => {
    e.preventDefault();
    btn.disabled = true;
    setMsg(out, 'info', 'Anmeldung läuft …');
    try {
      await api('POST', '/login', { body: { user: user.value, password: pw.value } });
      pw.value = '';
      await boot();
    } catch (err) {
      pw.value = '';
      setMsg(out, 'err', err.message);
      btn.disabled = false;
      pw.focus();
    }
  });
  root.appendChild(h('div', { class: 'login-wrap' }, form));
  user.focus();
}

function showSetupRemote() {
  stopPage();
  clear(root);
  root.appendChild(h('div', { class: 'login-wrap' }, h('div', { class: 'card login-card' },
    h('div', { class: 'row' }, h('img', { src: '/favicon.svg', width: '28', height: '28', alt: '' }), h('h1', {}, 'WinCache')),
    message('info', 'Die Anmeldung ist noch nicht eingerichtet.'),
    h('p', {}, 'Bis dahin ist das Web-Interface nur auf dem Server selbst erreichbar. Bitte dort ',
      h('code', {}, 'http://localhost:8080'), ' öffnen, unter „Einstellungen → Anmeldung“ die Domäne eintragen und speichern. Danach können sich Administratoren von jedem Rechner aus anmelden.'),
    h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => boot() }, 'Erneut prüfen')))));
}

async function logout() {
  try { await api('POST', '/logout', { body: {} }); } catch (e) { /* egal */ }
  await boot();
}

function pageFromHash() {
  const key = (location.hash || '').replace(/^#\/?/, '').split('?')[0];
  return PAGES.find((p) => p[0] === key) || PAGES[0];
}

function renderShell() {
  stopPage();
  clear(root);
  const s = state.session;
  const nav = h('nav', { class: 'tabs', 'aria-label': 'Bereiche' }, PAGES.map(([key, label]) => h('a', { href: '#/' + key, 'data-key': key }, label)));
  const icon = sv('svg', { width: 16, height: 16, viewBox: '0 0 16 16', 'aria-hidden': 'true' },
    sv('circle', { cx: 8, cy: 8, r: 6.25, fill: 'none', stroke: 'currentColor', 'stroke-width': 1.5 }),
    sv('path', { d: 'M8 1.75a6.25 6.25 0 0 1 0 12.5z', fill: 'currentColor' }));
  const theme = h('button', { class: 'btn ghost small', type: 'button', title: 'Hell/Dunkel umschalten', 'aria-label': 'Hell/Dunkel umschalten' }, icon);
  theme.addEventListener('click', () => {
    const dark = matchMedia('(prefers-color-scheme: dark)').matches;
    const cur = document.documentElement.getAttribute('data-theme') || (dark ? 'dark' : 'light');
    const next = cur === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try { localStorage.setItem('wc-theme', next); } catch (e) { /* ignorieren */ }
    route();
  });
  const user = s.setup_mode
    ? h('span', { class: 'badge admin', title: 'Die Anmeldung ist noch nicht eingerichtet' }, 'Einrichtung (lokal)')
    : h('div', { class: 'user' },
      h('span', { class: 'small' }, s.display || s.account),
      h('span', { class: 'badge ' + (s.role === 'admin' ? 'admin' : '') }, s.role === 'admin' ? 'Administrator' : 'Lesezugriff'),
      h('button', { class: 'btn small', onclick: logout }, 'Abmelden'));
  root.appendChild(h('header', { class: 'top' }, h('div', { class: 'top-inner' },
    h('a', { class: 'brand', href: '#/uebersicht' }, h('img', { src: '/favicon.svg', alt: '' }), 'WinCache'),
    nav, theme, user)));
  root.appendChild(h('main', { id: 'main' }));
  root.appendChild(footer());
  route();
}

function route() {
  const main = document.getElementById('main');
  if (!main) return;
  stopPage();
  clear(main);
  const [key, , fn] = pageFromHash();
  document.querySelectorAll('nav.tabs a').forEach((a) => {
    if (a.dataset.key === key) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
  });
  const page = { timers: [], key };
  current = page;
  try { fn(main, page); } catch (e) { main.appendChild(message('err', 'Die Seite konnte nicht aufgebaut werden: ' + e.message)); }
}

window.addEventListener('hashchange', () => { if (document.getElementById('main')) route(); });

async function boot() {
  let s;
  try {
    s = await api('GET', '/session');
  } catch (e) {
    clear(root);
    root.appendChild(h('div', { class: 'login-wrap' }, h('div', { class: 'card login-card' }, message('err', e.message),
      h('div', { class: 'actions' }, h('button', { class: 'btn', onclick: () => boot() }, 'Erneut versuchen')))));
    return;
  }
  state.session = s;
  if (s.authenticated) renderShell();
  else if (s.setup_remote) showSetupRemote();
  else showLogin();
}

// Sitzung regelmäßig prüfen (verlängert sie nicht)
setInterval(async () => {
  if (!state.session || !state.session.authenticated || document.hidden) return;
  try {
    const s = await api('GET', '/session', { poll: true });
    if (!s.authenticated) { state.session = s; showLogin('Die Sitzung ist abgelaufen. Bitte erneut anmelden.'); }
  } catch (e) { /* Verbindungsfehler: ignorieren */ }
}, 60000);

// ---------------------------------------------------------------------------
// Übersicht
// ---------------------------------------------------------------------------

const ENTITY = { hits: 3, misses: 1, bypass: 4, denied: 7, errors: 8 };

function pageOverview(main, page) {
  const banners = h('div', { class: 'stack' });
  const heroBox = h('section', { class: 'card' });
  const tiles = h('div', { class: 'grid tiles' });
  const health = h('div', { class: 'grid cols-2' });
  const chartsBox = h('div', { class: 'grid cols-2' });
  let last = null; // vorige Messung für Raten
  let rates = { req: 0, bytes: 0 };

  const reqChart = createChart({
    kind: 'stack', height: 220, label: 'Anfragen im Zeitverlauf', yFmt: fmtInt,
    series: [
      { key: 'hits', name: 'Treffer', cls: ENTITY.hits },
      { key: 'misses', name: 'Nachgeladen', cls: ENTITY.misses },
      { key: 'bypass', name: 'Durchgereicht', cls: ENTITY.bypass },
      { key: 'denied', name: 'Abgelehnt', cls: ENTITY.denied },
      { key: 'errors', name: 'Fehler', cls: ENTITY.errors },
    ],
    total: { name: 'Gesamt', fmt: fmtInt },
  });
  const byteChart = createChart({
    kind: 'line', height: 220, label: 'Datenmenge im Zeitverlauf', yFmt: fmtRate, binary: true,
    series: [
      { key: 'served', name: 'An Clients ausgeliefert', cls: 1 },
      { key: 'upstream', name: 'Aus dem Internet geladen', cls: 2 },
    ],
  });
  const latChart = createChart({
    kind: 'line', height: 200, label: 'Antwortzeit bis zum ersten Byte', yFmt: fmtMs,
    series: [{ key: 'p50', name: 'Median', cls: 1 }, { key: 'p95', name: '95 % der Anfragen', cls: 2 }],
  });
  const concChart = createChart({
    kind: 'line', height: 200, label: 'Gleichzeitige Anfragen (Spitze)', yFmt: fmtInt,
    series: [{ key: 'max_active', name: 'Gleichzeitige Anfragen', cls: 1 }],
  });

  const heroTitle = h('span', { class: 'sub' }, '');
  const range = rangeSwitch(() => loadSeries());

  main.appendChild(h('div', { class: 'stack' },
    banners, heroBox, tiles, health,
    h('div', { class: 'toolbar' }, h('h2', {}, 'Verlauf'), h('span', { class: 'grow' }), range),
    chartsBox));
  chartsBox.append(
    chartCard('Anfragen', 'je Zeitabschnitt', reqChart),
    chartCard('Datenmenge', 'Durchsatz', byteChart),
    chartCard('Antwortzeit', 'bis zum ersten Byte', latChart),
    chartCard('Last', 'Spitze gleichzeitiger Anfragen', concChart));

  async function loadSeries() {
    [reqChart, byteChart, latChart, concChart].forEach((c) => c.busy(true));
    try {
      const [res, sum] = await Promise.all([
        api('GET', '/series', { params: { range: state.range } }),
        api('GET', '/summary', { params: { range: state.range } }),
      ]);
      reqChart.setData(seriesData(res, {
        hits: (p) => p.hits, misses: (p) => p.misses, bypass: (p) => p.bypass, denied: (p) => p.denied, errors: (p) => p.errors,
      }));
      byteChart.setData(seriesData(res, { served: (p, st) => p.served / st, upstream: (p, st) => p.upstream / st }));
      latChart.setData(seriesData(res, { p50: (p) => p.p50, p95: (p) => p.p95 }));
      concChart.setData(seriesData(res, { max_active: (p) => p.max_active }));
      renderHero(sum);
    } catch (e) {
      if (e.status !== 401) chartsBox.prepend(message('err', e.message));
    }
    [reqChart, byteChart, latChart, concChart].forEach((c) => c.busy(false));
  }

  function renderHero(sum) {
    clear(heroBox);
    const [v, u] = bytesParts(sum.saved);
    const rate = sum.requests ? fmtPct(sum.hits, sum.requests - sum.denied - sum.errors) : '–';
    heroBox.append(
      h('div', { class: 'label muted' }, `Eingesparter Internetverkehr · ${RANGE_NAMES[sum.range]}`),
      h('div', { class: 'hero' },
        h('div', { class: 'figure num' }, v, h('small', {}, u)),
        h('div', { class: 'facts' },
          h('span', {}, `${fmtBytes(sum.served)} an Clients ausgeliefert, ${fmtBytes(sum.upstream)} aus dem Internet geladen`),
          h('span', {}, `${fmtInt(sum.requests)} Anfragen von ${fmtInt(sum.clients)} Clients · Trefferquote ${rate}`))));
  }

  function renderLive(o) {
    const l = o.live;
    if (last && o.now > last.now) {
      const dt = o.now - last.now;
      rates = { req: Math.max(0, (l.requests - last.l.requests) / dt), bytes: Math.max(0, (l.bytes_served - last.l.bytes_served) / dt) };
    }
    last = { now: o.now, l };

    clear(banners);
    if (o.restart_required) banners.appendChild(h('div', { class: 'banner warn' }, h('span', {}, h('b', {}, 'Neustart erforderlich. '), 'Das Cache-Verzeichnis wurde geändert; die Änderung gilt erst nach einem Neustart.')));
    if (!o.db.ok) banners.appendChild(h('div', { class: 'banner crit' }, h('span', {}, h('b', {}, 'Datenbank nicht erreichbar. '), 'Der Cache liefert weiter aus, Statistik und Einstellungen sind eingeschränkt.')));
    else if (o.db.last_flush_error) banners.appendChild(h('div', { class: 'banner warn' }, h('span', {}, h('b', {}, 'Statistik konnte nicht gespeichert werden: '), o.db.last_flush_error)));
    if (o.db.dropped_events > 0) banners.appendChild(h('div', { class: 'banner warn' }, h('span', {}, h('b', {}, `${fmtInt(o.db.dropped_events)} Ereignisse verworfen. `), 'Die Datenbank kam mit dem Schreiben nicht nach; Zähler sind trotzdem vollständig.')));
    if (o.update && o.update.available) banners.appendChild(h('div', { class: 'banner info' }, h('span', {}, h('b', {}, `Update auf Version ${o.update.latest} verfügbar. `), h('a', { href: '#/einstellungen' }, 'Zu den Einstellungen'))));
    if (state.session.setup_mode) banners.appendChild(h('div', { class: 'banner warn' }, h('span', {}, h('b', {}, 'Einrichtungsmodus: '), 'Die Anmeldung ist noch nicht eingerichtet, deshalb ist das Web-Interface nur auf diesem Server erreichbar. Bitte unter „Einstellungen → Anmeldung“ die Domäne eintragen.')));

    const frac = o.cache.max_bytes ? o.cache.bytes / o.cache.max_bytes : 0;
    clear(tiles);
    tiles.append(
      tile('Anfragen pro Sekunde', nf1.format(rates.req), '', `seit Start ${fmtInt(l.requests)}`),
      tile('Durchsatz', ...bytesParts(rates.bytes).map((x, i) => (i === 1 ? x + '/s' : x)), `Treffer ${fmtPct(l.hits, l.hits + l.misses + l.bypass)}`),
      tile('Offene Verbindungen', fmtInt(l.active_conns), '', `${fmtInt(l.active_requests)} Anfragen aktiv · ${fmtInt(l.active_fetches)} Abrufe`),
      h('div', { class: 'card tile' },
        h('div', { class: 'label' }, 'Cache-Belegung'),
        h('div', { class: 'value num' }, fmtBytes(o.cache.bytes), h('small', {}, `von ${fmtBytes(o.cache.max_bytes)}`)),
        meter(frac),
        h('div', { class: 'note' }, `${fmtInt(o.cache.objects)} ${o.cache.objects === 1 ? 'Objekt' : 'Objekte'}`)));
    if (l.conn_rejected > 0) tiles.appendChild(tile('Abgewiesene Verbindungen', fmtInt(l.conn_rejected), '', 'Verbindungsgrenze erreicht'));

    clear(health);
    const ls = Object.entries(o.listeners || {}).map(([k, v]) => {
      const name = { cache: 'Cache-Server (HTTP)', cache_tls: 'Cache-Server (HTTPS)', admin: 'Web-Interface' }[k] || k;
      if (!v.wanted) return null;
      const ok = !!v.active && !v.error;
      return h('div', { class: 'row' }, statusLine(ok ? 'ok' : 'err', name, v.active ? `${v.active}${v.https ? ' · HTTPS' : ''}` : (v.error || 'nicht aktiv')),
        v.error && v.active ? h('span', { class: 'small', title: v.error }, v.error) : null);
    }).filter(Boolean);
    health.append(
      h('section', { class: 'card' }, h('header', {}, h('h2', {}, 'Dienste')), h('div', { class: 'stack' }, ls,
        statusLine(o.db.ok ? 'ok' : 'err', 'Datenbank', o.db.ok ? 'verbunden' : 'nicht erreichbar'))),
      h('section', { class: 'card' }, h('header', {}, h('h2', {}, 'Betrieb')),
        h('dl', { class: 'kv' },
          h('dt', {}, 'Version'), h('dd', {}, o.version),
          h('dt', {}, 'Laufzeit'), h('dd', {}, fmtUptime(o.now - o.started)),
          h('dt', {}, 'Letzte Bereinigung'), h('dd', {}, o.cache.last_sweep ? `${fmtAgo(o.cache.last_sweep.t)} · ${fmtInt(o.cache.last_sweep.evicted_objects)} Objekte, ${fmtBytes(o.cache.last_sweep.evicted_bytes)}` : 'noch nicht'),
          h('dt', {}, 'Angemeldete Sitzungen'), h('dd', {}, fmtInt(o.sessions)),
          h('dt', {}, 'Anfrageprotokoll'), h('dd', {}, { off: 'aus', errors: 'nur Fehler', nonhits: 'alles außer Treffer', all: 'alle Anfragen' }[o.request_log] || o.request_log))));
  }

  async function loadLive() {
    try { renderLive(await api('GET', '/overview', { poll: true })); } catch (e) { /* nächster Versuch */ }
  }

  loadLive();
  loadSeries();
  every(page, 3000, loadLive);
  every(page, 30000, loadSeries);
}

// ---------------------------------------------------------------------------
// Clients
// ---------------------------------------------------------------------------

function pageClients(main, page) {
  const st = { q: '', sort: 'served', dir: 'desc', page: 0 };
  const out = h('div', {});
  const search = h('input', { type: 'search', placeholder: 'IP-Adresse beginnt mit …', 'aria-label': 'Client suchen' });
  const range = rangeSwitch(() => { st.page = 0; load(); });
  search.addEventListener('input', debounce(() => { st.q = search.value.trim(); st.page = 0; load(); }, 300));
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Clients'), h('span', { class: 'grow' }), search, range),
    h('section', { class: 'card' }, out)));

  async function load() {
    out.classList.add('faded');
    try {
      const r = await api('GET', '/clients', { params: { range: state.range, q: st.q, sort: st.sort, dir: st.dir, page: st.page, per: 50 } });
      clear(out);
      out.append(dataTable([
        { label: 'Client', sort: 'ip', cls: 'mono', fmt: (c) => c.client },
        { label: 'Anfragen', sort: 'requests', r: true, fmt: (c) => fmtInt(c.requests) },
        { label: 'Trefferquote', sort: 'hits', r: true, fmt: (c) => fmtPct(c.hits, c.hits + c.misses + c.bypass) },
        { label: 'Fehler', sort: 'errors', r: true, fmt: (c) => (c.errors ? fmtInt(c.errors) : '–') },
        { label: 'Ausgeliefert', sort: 'served', r: true, fmt: (c) => fmtBytes(c.served) },
        { label: 'Aus Cache', sort: 'saved', r: true, fmt: (c) => fmtBytes(c.saved) },
        { label: 'Zuletzt gesehen', sort: 'last', r: true, cls: 'nowrap', fmt: (c) => fmtAgo(c.last) },
      ], r.items, {
        sort: st.sort, dir: st.dir, empty: st.q ? 'Kein Client gefunden.' : 'Im gewählten Zeitraum gab es keine Anfragen.',
        onSort: (k) => { if (st.sort === k) st.dir = st.dir === 'desc' ? 'asc' : 'desc'; else { st.sort = k; st.dir = k === 'ip' ? 'asc' : 'desc'; } st.page = 0; load(); },
      }), pager(r.page, r.total, r.per, false, (p) => { st.page = p; load(); }));
    } catch (e) { setMsg(out, 'err', e.message); }
    out.classList.remove('faded');
  }
  load();
  every(page, 30000, load);
}

// ---------------------------------------------------------------------------
// Quellen (Hosts)
// ---------------------------------------------------------------------------

function pageHosts(main, page) {
  const out = h('div', {});
  const tops = h('div', {});
  const range = rangeSwitch(() => load());
  let topSort = 'served';
  const sortSeg = h('div', { class: 'seg', role: 'group', 'aria-label': 'Sortierung' });
  const sb = [['served', 'Datenmenge'], ['requests', 'Anfragen']].map(([k, label]) => h('button', {
    type: 'button', 'aria-pressed': String(topSort === k),
    onclick: () => { topSort = k; sb.forEach((b, i) => b.setAttribute('aria-pressed', String(i === (k === 'served' ? 0 : 1)))); loadTop(); },
  }, label));
  addKids(sortSeg, sb);
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Quellen'), h('span', { class: 'grow' }), range),
    h('section', { class: 'card' }, h('header', {}, h('h2', {}, 'Hosts'), h('span', { class: 'sub' }, 'Microsoft-Server, von denen Inhalte kommen')), out),
    h('section', { class: 'card' }, h('header', {}, h('h2', {}, 'Meistgeladene Objekte'), h('span', { class: 'grow' }), sortSeg), tops)));

  async function load() {
    out.classList.add('faded');
    try {
      const r = await api('GET', '/hosts', { params: { range: state.range } });
      clear(out);
      out.append(dataTable([
        { label: 'Host', cls: 'mono', fmt: (x) => x.host },
        { label: 'Anfragen', r: true, fmt: (x) => fmtInt(x.requests) },
        { label: 'Trefferquote', r: true, fmt: (x) => fmtPct(x.hits, x.hits + x.misses + x.bypass) },
        { label: 'Ausgeliefert', r: true, fmt: (x) => fmtBytes(x.served) },
        { label: 'Aus dem Internet', r: true, fmt: (x) => fmtBytes(x.upstream) },
        { label: 'Gespart', r: true, fmt: (x) => fmtBytes(Math.max(0, x.served - x.upstream)) },
      ], r.items, { empty: 'Im gewählten Zeitraum gab es keine Anfragen.' }));
    } catch (e) { setMsg(out, 'err', e.message); }
    out.classList.remove('faded');
    loadTop();
  }
  async function loadTop() {
    try {
      const r = await api('GET', '/objects/top', { params: { range: state.range, sort: topSort } });
      clear(tops);
      tops.appendChild(dataTable([
        { label: 'Host', cls: 'nowrap', fmt: (x) => x.host },
        { label: 'Pfad', cls: 'path', fmt: (x) => x.path },
        { label: 'Größe', r: true, fmt: (x) => fmtBytes(x.size) },
        { label: 'Anfragen', r: true, fmt: (x) => fmtInt(x.requests) },
        { label: 'Ausgeliefert', r: true, fmt: (x) => fmtBytes(x.served) },
      ], r.items, { empty: 'Noch keine Daten.' }));
    } catch (e) { setMsg(tops, 'err', e.message); }
  }
  load();
  every(page, 60000, load);
}

// ---------------------------------------------------------------------------
// Cache-Inhalt
// ---------------------------------------------------------------------------

function pageCache(main, page) {
  const st = { q: '', sort: 'access', dir: 'desc', page: 0 };
  const out = h('div', {});
  const result = h('div', {});
  const search = h('input', { type: 'search', placeholder: 'Host oder Pfad enthält …', 'aria-label': 'Objekte suchen' });
  search.addEventListener('input', debounce(() => { st.q = search.value.trim(); st.page = 0; load(); }, 300));
  const actions = isAdmin() ? h('div', { class: 'row' },
    h('button', { class: 'btn', onclick: async () => {
      try { const r = await api('POST', '/cache/sweep', { body: {} }); setMsg(result, 'ok', `Bereinigung beendet: ${fmtInt(r.evicted_objects)} Objekte (${fmtBytes(r.evicted_bytes)}) entfernt.`); load(); } catch (e) { setMsg(result, 'err', e.message); }
    } }, 'Jetzt bereinigen'),
    h('button', { class: 'btn danger', onclick: async () => {
      if (!await dialogConfirm('Cache leeren?', 'Alle zwischengespeicherten Dateien werden gelöscht. Clients laden sie danach erneut aus dem Internet.', 'Cache leeren', true)) return;
      try { await api('POST', '/cache/clear', { body: {} }); setMsg(result, 'ok', 'Der Cache wurde geleert.'); load(); } catch (e) { setMsg(result, 'err', e.message); }
    } }, 'Cache leeren')) : null;
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Cache-Inhalt'), h('span', { class: 'grow' }), search, actions),
    result,
    h('section', { class: 'card' }, out)));

  async function purge(o) {
    if (!await dialogConfirm('Objekt entfernen?', `${o.host}${o.path}`, 'Entfernen', true)) return;
    try { await api('POST', '/cache/purge', { body: { key: o.key } }); setMsg(result, 'ok', 'Das Objekt wurde entfernt.'); load(); } catch (e) { setMsg(result, 'err', e.message); }
  }

  async function load() {
    out.classList.add('faded');
    try {
      const r = await api('GET', '/cache/objects', { params: { q: st.q, sort: st.sort, dir: st.dir, page: st.page, per: 50 } });
      clear(out);
      const cols = [
        { label: 'Host', sort: 'host', cls: 'nowrap', fmt: (o) => o.host },
        { label: 'Pfad', cls: 'path', fmt: (o) => o.path },
        { label: 'Größe', sort: 'total', r: true, fmt: (o) => fmtBytes(o.total) },
        { label: 'Auf Platte', sort: 'size', r: true, fmt: (o) => fmtBytes(o.disk_bytes) },
        { label: 'Abschnitte', r: true, fmt: (o) => `${fmtInt(o.slices_cached)} / ${fmtInt(o.slices_total)}` },
        { label: 'Geladen', sort: 'fetched', r: true, cls: 'nowrap', fmt: (o) => fmtAgo(o.fetched_at) },
        { label: 'Zuletzt benutzt', sort: 'access', r: true, cls: 'nowrap', fmt: (o) => fmtAgo(o.last_access) },
      ];
      if (isAdmin()) cols.push({ label: '', fmt: (o) => h('button', { class: 'btn small ghost', 'aria-label': 'Objekt entfernen', onclick: () => purge(o) }, 'Entfernen') });
      out.appendChild(h('p', { class: 'muted small' }, `${fmtInt(r.total)} Objekte · ${fmtBytes(r.disk_bytes)} auf der Platte`));
      out.append(dataTable(cols, r.items, {
        sort: st.sort, dir: st.dir, empty: st.q ? 'Keine Treffer.' : 'Der Cache ist leer.',
        onSort: (k) => { if (st.sort === k) st.dir = st.dir === 'desc' ? 'asc' : 'desc'; else { st.sort = k; st.dir = k === 'host' ? 'asc' : 'desc'; } st.page = 0; load(); },
      }), pager(r.page, r.total, r.per, false, (p) => { st.page = p; load(); }));
    } catch (e) { setMsg(out, 'err', e.message); }
    out.classList.remove('faded');
  }
  load();
}

// ---------------------------------------------------------------------------
// Anfragen (live und aus der Datenbank)
// ---------------------------------------------------------------------------

function requestsTable(items, empty) {
  return dataTable([
    { label: 'Zeit', cls: 'nowrap', fmt: (e) => dmhmsf(e.t) },
    { label: 'Client', cls: 'mono nowrap', fmt: (e) => e.client },
    { label: 'Ergebnis', fmt: (e) => h('span', { class: 'kind ' + e.cache }, e.cache) },
    { label: 'Status', r: true, fmt: (e) => String(e.status) },
    { label: 'Host', cls: 'nowrap', fmt: (e) => e.host },
    { label: 'Pfad', cls: 'path', fmt: (e) => e.path + (e.range ? '  [' + e.range + ']' : '') },
    { label: 'Bytes', r: true, fmt: (e) => fmtBytes(e.bytes) },
    { label: 'Dauer', r: true, fmt: (e) => fmtMs(e.ms) },
  ], items, { empty });
}
const secf = new Intl.DateTimeFormat('de-DE', { day: '2-digit', month: '2-digit', hour: '2-digit', minute: '2-digit', second: '2-digit' });
function dmhmsf(ms) { return secf.format(new Date(ms)); }

function pageRequests(main, page) {
  const st = { mode: 'live', q: '', cache: '', hours: 24, errors: false, page: 0 };
  const out = h('div', {});
  const note = h('div', {});
  const filters = h('div', { class: 'toolbar' });
  const modes = h('div', { class: 'seg', role: 'group', 'aria-label': 'Ansicht' });
  const mb = [['live', 'Live'], ['db', 'Verlauf (Datenbank)']].map(([k, label]) => h('button', {
    type: 'button', 'aria-pressed': String(st.mode === k),
    onclick: () => { st.mode = k; st.page = 0; mb.forEach((b, i) => b.setAttribute('aria-pressed', String(i === (k === 'live' ? 0 : 1)))); drawFilters(); load(); },
  }, label));
  addKids(modes, mb);
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Anfragen'), h('span', { class: 'grow' }), modes),
    note, filters, h('section', { class: 'card' }, out)));

  function drawFilters() {
    clear(filters);
    const q = h('input', { type: 'search', value: st.q, placeholder: st.mode === 'live' ? 'Client, Host oder Pfad …' : 'Pfad enthält …', 'aria-label': 'Filter' });
    q.addEventListener('input', debounce(() => { st.q = q.value.trim(); st.page = 0; load(); }, 300));
    filters.appendChild(q);
    if (st.mode === 'db') {
      const cache = h('select', { 'aria-label': 'Ergebnis' }, [['', 'Alle Ergebnisse'], ['HIT', 'Treffer'], ['MISS', 'Nachgeladen'], ['BYPASS', 'Durchgereicht'], ['DENIED', 'Abgelehnt'], ['ERROR', 'Fehler']].map(([v, l]) => h('option', { value: v, selected: st.cache === v }, l)));
      cache.addEventListener('change', () => { st.cache = cache.value; st.page = 0; load(); });
      const hours = h('select', { 'aria-label': 'Zeitraum' }, [[1, 'letzte Stunde'], [6, 'letzte 6 Stunden'], [24, 'letzte 24 Stunden'], [72, 'letzte 3 Tage'], [168, 'letzte 7 Tage']].map(([v, l]) => h('option', { value: String(v), selected: st.hours === v }, l)));
      hours.addEventListener('change', () => { st.hours = Number(hours.value); st.page = 0; load(); });
      const err = h('input', { type: 'checkbox', id: 'f-err', checked: st.errors });
      err.addEventListener('change', () => { st.errors = err.checked; st.page = 0; load(); });
      filters.append(cache, hours, h('label', { class: 'row', for: 'f-err' }, err, 'nur Fehler'));
    }
  }

  async function load() {
    out.classList.add('faded');
    try {
      if (st.mode === 'live') {
        const r = await api('GET', '/requests/live', { params: { q: st.q }, poll: true });
        setMsg(note, r.log_mode === 'off' ? 'info' : null, r.log_mode === 'off' ? 'Das Anfrageprotokoll ist ausgeschaltet. Unter „Einstellungen → Statistik“ lässt es sich aktivieren.' : '');
        clear(out);
        out.appendChild(h('p', { class: 'muted small' }, `Die letzten ${fmtInt(r.items.length)} Anfragen im Arbeitsspeicher, neueste zuerst. Aktualisierung alle 3 Sekunden.`));
        out.appendChild(requestsTable(r.items.slice(0, 300), 'Noch keine Anfragen.'));
      } else {
        const r = await api('GET', '/requests', { params: { path: st.q, cache: st.cache, hours: st.hours, errors: st.errors, page: st.page } });
        const mode = { off: 'ausgeschaltet', errors: 'nur Fehler', nonhits: 'alles außer Treffer', all: 'alle Anfragen' }[r.log_mode] || r.log_mode;
        setMsg(note, 'info', `Gespeichert wird: ${mode}. Treffer erscheinen nur, wenn das Anfrageprotokoll auf „alle Anfragen“ steht.`);
        clear(out);
        out.appendChild(requestsTable(r.items, 'Keine passenden Anfragen gespeichert.'));
        out.appendChild(pager(r.page, null, 100, r.more, (p) => { st.page = p; load(); }));
      }
    } catch (e) { setMsg(out, 'err', e.message); }
    out.classList.remove('faded');
  }
  drawFilters();
  load();
  every(page, 3000, () => { if (st.mode === 'live') load(); });
}

// ---------------------------------------------------------------------------
// Protokoll
// ---------------------------------------------------------------------------

function pageLog(main, page) {
  const st = { q: '', level: 3, audit: false, page: 0 };
  const out = h('div', {});
  const q = h('input', { type: 'search', placeholder: 'Text enthält …', 'aria-label': 'Protokoll durchsuchen' });
  q.addEventListener('input', debounce(() => { st.q = q.value.trim(); st.page = 0; load(); }, 300));
  const level = h('select', { 'aria-label': 'Stufe' }, [[1, 'nur Fehler'], [2, 'Warnungen und Fehler'], [3, 'alle Meldungen']].map(([v, l]) => h('option', { value: String(v), selected: v === 3 }, l)));
  level.addEventListener('change', () => { st.level = Number(level.value); st.page = 0; load(); });
  const audit = h('input', { type: 'checkbox', id: 'f-audit' });
  audit.addEventListener('change', () => { st.audit = audit.checked; st.page = 0; load(); });
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Protokoll'), h('span', { class: 'grow' }), q, level, h('label', { class: 'row', for: 'f-audit' }, audit, 'nur Anmeldungen und Änderungen')),
    h('section', { class: 'card' }, out)));
  const LV = { 1: 'Fehler', 2: 'Warnung', 3: 'Info' };
  async function load() {
    out.classList.add('faded');
    try {
      const r = await api('GET', '/logs', { params: { q: st.q, level: st.level, audit: st.audit, page: st.page } });
      clear(out);
      out.append(dataTable([
        { label: 'Zeit', cls: 'nowrap', fmt: (e) => dmhmsf(e.t) },
        { label: 'Stufe', fmt: (e) => h('span', { class: 'status ' + (e.level === 1 ? 'err' : e.level === 2 ? 'warn' : 'ok') }, LV[e.level] || e.level) },
        { label: 'Meldung', fmt: (e) => e.message },
      ], r.items, { empty: 'Keine Meldungen.' }), pager(r.page, null, 100, r.more, (p) => { st.page = p; load(); }));
    } catch (e) { setMsg(out, 'err', e.message); }
    out.classList.remove('faded');
  }
  load();
  every(page, 15000, () => { if (st.page === 0) load(); });
}

// ---------------------------------------------------------------------------
// Einstellungen
// ---------------------------------------------------------------------------

/** Formularfeld; liefert {el, get(), changed(), reset()} */
function makeField(f, cur, disabled) {
  const id = 'fld-' + f.key;
  let input;
  let get;
  if (f.type === 'bool') {
    input = h('input', { type: 'checkbox', id, checked: !!cur, disabled });
    get = () => input.checked;
  } else if (f.type === 'select') {
    input = h('select', { id, disabled }, f.options.map(([v, l]) => h('option', { value: v, selected: v === cur }, l)));
    get = () => input.value;
  } else if (f.type === 'number') {
    input = h('input', { type: 'number', id, value: String(cur ?? ''), min: f.min, max: f.max, step: '1', disabled, inputmode: 'numeric' });
    get = () => (input.value === '' ? NaN : Number(input.value));
  } else if (f.type === 'list') {
    input = h('textarea', { id, rows: String(f.rows || 4), spellcheck: 'false', disabled, placeholder: f.placeholder || '' });
    input.value = (cur || []).join('\n');
    get = () => input.value.split('\n').map((x) => x.trim()).filter(Boolean);
  } else if (f.type === 'pem') {
    input = h('textarea', { id, rows: '6', spellcheck: 'false', disabled, placeholder: '-----BEGIN CERTIFICATE-----' });
    input.value = cur || '';
    get = () => input.value;
  } else if (f.type === 'secret') {
    input = h('input', { type: 'password', id, autocomplete: 'new-password', disabled, placeholder: f.set ? '•••••••• gesetzt (leer = behalten)' : (f.placeholder || '') });
    get = () => input.value;
  } else {
    input = h('input', { type: 'text', id, value: cur ?? '', disabled, spellcheck: 'false', autocomplete: 'off', placeholder: f.placeholder || '' });
    get = () => input.value.trim();
  }
  const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);
  const inline = f.type === 'bool';
  const el = h('div', { class: 'field' + (f.wide ? ' wide' : '') },
    inline
      ? h('div', { class: 'inline' }, input, h('label', { class: 'l', for: id }, f.label))
      : [h('label', { class: 'l', for: id }, f.label), f.unit ? h('div', { class: 'inline' }, input, h('span', { class: 'muted nowrap' }, f.unit)) : input],
    f.help ? h('div', { class: 'help' }, f.help) : null);
  return { el, get, input, changed: () => (f.type === 'secret' ? get() !== '' : !same(get(), cur)) };
}

/** Abschnitt mit eigenem Speichern-Knopf. Eigene Prüfung für Anmeldung über opts.beforeSave. */
function settingsSection(title, sub, fields, data, opts) {
  const o = opts || {};
  const disabled = !isAdmin();
  const s = data.settings;
  const made = fields.map((f) => {
    const cur = f.secretKey ? undefined : f.value !== undefined ? f.value : s[f.key];
    return { f, ctl: makeField(f, cur, disabled) };
  });
  const msg = h('div', {});
  const save = h('button', { class: 'btn primary', type: 'button', disabled }, 'Speichern');
  const extra = o.extra ? o.extra(msg, () => collect(true)) : null;

  function collect(all) {
    const patch = {};
    for (const { f, ctl } of made) {
      if (!all && !ctl.changed()) continue;
      const v = ctl.get();
      if (f.type === 'number' && Number.isNaN(v)) throw new Error(`${f.label}: bitte eine Zahl eingeben.`);
      patch[f.key] = f.type === 'secret' && v === '-' ? '' : v;
    }
    return patch;
  }

  async function doSave(force) {
    let patch;
    try { patch = collect(false); } catch (e) { setMsg(msg, 'err', e.message); return; }
    if (!Object.keys(patch).length) { setMsg(msg, 'info', 'Keine Änderungen.'); return; }
    save.disabled = true;
    setMsg(msg, 'info', o.beforeSave ? 'Wird gespeichert und geprüft …' : 'Wird gespeichert …');
    try {
      const r = await api('POST', '/settings', { body: { settings: patch, force: !!force } });
      state.settings = r;
      if (Object.keys(patch).some((k) => k.startsWith('tls_'))) state.tls = await api('GET', '/tls');
      let text = 'Gespeichert. Die Änderung gilt sofort.';
      if (r.info && r.info.restart_required) text = 'Gespeichert. Das Cache-Verzeichnis gilt erst nach einem Neustart (Einstellungen → System).';
      if (patch.admin_https !== undefined || patch.admin_listen !== undefined) text += ' Hinweis: Wenn sich Adresse oder Verschlüsselung des Web-Interfaces geändert haben, die Seite bitte unter der neuen Adresse öffnen.';
      renderSettingsBody();
      const m2 = document.getElementById('settings-msg');
      if (m2) setMsg(m2, 'ok', text);
    } catch (e) {
      const box = msg;
      clear(box);
      box.appendChild(message('err', e.message));
      if (o.beforeSave && /aussperren/.test(e.message)) {
        box.appendChild(h('div', { class: 'actions' }, h('button', { class: 'btn danger small', onclick: async () => {
          if (await dialogConfirm('Trotzdem speichern?', 'Die Anmeldung wurde nicht geprüft. Wenn die Einstellungen nicht stimmen, kann sich niemand mehr am Web-Interface anmelden. Wiederherstellung dann nur auf dem Server (Startparameter --reset-login).', 'Trotzdem speichern', true)) doSave(true);
        } }, 'Trotzdem speichern')));
      }
      save.disabled = false;
    }
  }
  save.addEventListener('click', () => doSave(false));

  return h('section', { class: 'card' },
    h('header', {}, h('h2', {}, title), h('span', { class: 'sub grow' }, sub || '')),
    h('div', { class: 'form' }, made.map((m) => m.ctl.el)),
    h('div', { class: 'actions' }, disabled ? h('span', { class: 'muted' }, 'Nur Administratoren können Einstellungen ändern.') : [save, extra]),
    msg);
}

const SECTIONS = [
  ['cache', 'Cache'],
  ['zugriff', 'Zugriff'],
  ['leistung', 'Leistung'],
  ['statistik', 'Statistik'],
  ['update', 'Update'],
  ['anmeldung', 'Web-Interface und Anmeldung'],
  ['https', 'HTTPS'],
  ['system', 'System'],
];

function pageSettings(main, page) {
  state.settingsSection = state.settingsSection || 'cache';
  const nav = h('div', { class: 'seg section-nav', role: 'group', 'aria-label': 'Bereich' });
  const body = h('div', { class: 'stack', id: 'settings-body' });
  const msgBox = h('div', { id: 'settings-msg' });
  const btns = SECTIONS.map(([k, label]) => h('button', {
    type: 'button', 'aria-pressed': String(state.settingsSection === k),
    onclick: () => { state.settingsSection = k; btns.forEach((b, i) => b.setAttribute('aria-pressed', String(SECTIONS[i][0] === k))); setMsg(msgBox, null, ''); renderSettingsBody(); },
  }, label));
  addKids(nav, btns);
  main.appendChild(h('div', { class: 'stack' },
    h('div', { class: 'toolbar' }, h('h2', {}, 'Einstellungen'), h('span', { class: 'grow' }), nav),
    msgBox, body));
  page.nav = nav;
  (async () => {
    try {
      state.settings = await api('GET', '/settings');
      state.update = await api('GET', '/update');
      state.tls = await api('GET', '/tls');
      renderSettingsBody();
    } catch (e) { setMsg(body, 'err', e.message); }
  })();
  every(page, 5000, async () => {
    if (state.settingsSection !== 'update') return;
    try {
      const u = await api('GET', '/update', { poll: true });
      if (u.status !== (state.update && state.update.status) || u.update_available !== (state.update && state.update.update_available)) {
        state.update = u; renderSettingsBody();
      }
    } catch (e) { /* weiter */ }
  });
}

function renderSettingsBody() {
  const body = document.getElementById('settings-body');
  if (!body || !state.settings) return;
  const d = state.settings;
  clear(body);
  const sec = state.settingsSection;
  if (sec === 'cache') body.append(sectionCache(d));
  else if (sec === 'zugriff') body.append(sectionAccess(d));
  else if (sec === 'leistung') body.append(sectionPerf(d));
  else if (sec === 'statistik') sectionStats(d, body);
  else if (sec === 'update') sectionUpdate(d, body);
  else if (sec === 'anmeldung') body.append(sectionLogin(d));
  else if (sec === 'https') sectionHttps(d, body);
  else sectionSystem(d, body);
}

function sectionCache(d) {
  return settingsSection('Cache-Server', 'Wo Clients den Cache erreichen und wie viel er speichert', [
    { key: 'cache_listen', label: 'Adresse (HTTP)', placeholder: '0.0.0.0:80', help: 'Adresse und Port, auf denen Clients zugreifen. Windows-Delivery-Optimization nutzt Port 80.' },
    { key: 'cache_tls_listen', label: 'Adresse (HTTPS), optional', placeholder: 'leer = aus, z. B. 0.0.0.0:443', help: 'Zusätzlicher verschlüsselter Port. Benötigt ein Zertifikat (Bereich „HTTPS“).' },
    { key: 'cache_dir', label: 'Cache-Verzeichnis', placeholder: 'leer = im Datenverzeichnis', help: 'Eine Änderung gilt erst nach einem Neustart; vorhandene Dateien werden nicht verschoben.' },
    { key: 'max_size_mb', label: 'Maximale Größe', type: 'number', min: 100, unit: 'MiB', help: 'Ist der Cache voll, werden die am längsten ungenutzten Objekte entfernt.' },
    { key: 'max_connections_per_ip', label: 'Verbindungen je Client-Adresse', type: 'number', min: 0, max: 100000, help: '0 = unbegrenzt. Begrenzt, wie viele Verbindungen eine einzelne Adresse am Cache-Port gleichzeitig offen halten darf. Hinter NAT teilen sich viele Clients eine Adresse – dann großzügig wählen (z. B. 200).' },
    { key: 'client_write_timeout_secs', label: 'Zeitlimit beim Senden an Clients', type: 'number', min: 0, max: 3600, unit: 'Sekunden', help: 'Nimmt ein Client so lange keine Daten an (sehr langsame oder hängende Verbindung), wird die Verbindung getrennt. 0 = aus.' },
    { key: 'slice_kb', label: 'Abschnittsgröße (Slice)', type: 'number', min: 64, max: 16384, unit: 'KiB', help: 'Delivery Optimization fordert 1 MiB große Teile an; die Voreinstellung 1024 passt dazu. Gilt für neue Objekte.' },
    { key: 'max_age_days', label: 'Maximales Alter', type: 'number', min: 1, unit: 'Tage', help: 'Objekte, die so lange nicht abgerufen wurden, werden entfernt.' },
    { key: 'upstream_scheme', label: 'Verbindung zum Microsoft-Server', type: 'select', options: [['http', 'HTTP (üblich)'], ['https', 'HTTPS']], help: 'Die Inhalte sind durch Microsoft signiert; HTTP ist üblich. HTTPS nur, wenn die Firewall HTTP verbietet.' },
  ], d);
}

function sectionAccess(d) {
  return settingsSection('Erlaubte Quellen', 'Welche Server der Cache anfragen darf', [
    { key: 'allow_hosts', label: 'Erlaubte Hosts', type: 'list', rows: 8, wide: true, placeholder: 'leer = Standardliste', help: `Ein Eintrag pro Zeile, z. B. *.dl.delivery.mp.microsoft.com. Leer lassen verwendet die Standardliste (${d.defaults.allow_hosts.join(', ')}).` },
    { key: 'bypass_hosts', label: 'Hosts ohne Zwischenspeicherung', type: 'list', rows: 4, wide: true, placeholder: 'leer = Standardliste', help: `Werden durchgereicht, aber nicht gespeichert. Standard: ${d.defaults.bypass_hosts.join(', ')}.` },
  ], d);
}

function sectionPerf(d) {
  return settingsSection('Leistung und Grenzen', 'Für Netze mit vielen Clients', [
    { key: 'max_connections', label: 'Maximale gleichzeitige Verbindungen', type: 'number', min: 100, max: 100000, help: 'Obergrenze gleichzeitig offener Verbindungen (Clients plus Verwaltung); weitere werden abgewiesen. Empfehlungen je Hardware: Dokumentation „Leistung“.' },
    { key: 'upstream_concurrency', label: 'Gleichzeitige Abrufe aus dem Internet', type: 'number', min: 1, max: 4096, help: 'Begrenzt die Last auf die Internetanbindung, wenn viele Clients dieselbe neue Datei anfordern (sie warten dann gemeinsam auf einen Abruf).' },
    { key: 'sweep_secs', label: 'Bereinigung alle', type: 'number', min: 10, unit: 'Sekunden' },
    { key: 'evict_grace_secs', label: 'Schonfrist vor dem Entfernen', type: 'number', min: 0, unit: 'Sekunden', help: 'Frisch geladene oder gerade benutzte Objekte bleiben mindestens so lange erhalten.' },
  ], d);
}

function sectionStats(d, body) {
  body.append(settingsSection('Statistik und Aufbewahrung', 'Metriken, Anfrageprotokoll und Programmprotokoll liegen in PostgreSQL', [
    { key: 'request_log', label: 'Anfrageprotokoll', type: 'select', options: [['off', 'aus'], ['errors', 'nur Fehler'], ['nonhits', 'alles außer Treffer'], ['all', 'alle Anfragen']], help: 'Bei vielen Clients erzeugt „alle Anfragen“ viele Zeilen. „Alles außer Treffer“ ist meist ausreichend; die Zähler und Diagramme sind immer vollständig.' },
    { key: 'retain_requests_days', label: 'Anfrageprotokoll aufbewahren', type: 'number', min: 1, max: 365, unit: 'Tage' },
    { key: 'retain_minute_days', label: 'Minutenwerte aufbewahren', type: 'number', min: 1, unit: 'Tage' },
    { key: 'retain_detail_days', label: 'Client-/Host-Statistik aufbewahren', type: 'number', min: 1, unit: 'Tage' },
    { key: 'retain_log_days', label: 'Programmprotokoll aufbewahren', type: 'number', min: 1, unit: 'Tage' },
  ], d));
  const box = h('section', { class: 'card' }, h('header', {}, h('h2', {}, 'Speicherbedarf der Datenbank')), h('div', { id: 'dbinfo' }, h('span', { class: 'muted' }, 'Wird geladen …')));
  body.append(box);
  api('GET', '/dbinfo').then((r) => {
    const t = document.getElementById('dbinfo');
    if (!t) return;
    clear(t);
    t.append(h('p', {}, `Gesamt: ${fmtBytes(r.database_bytes)}`), dataTable([
      { label: 'Tabelle', cls: 'mono', fmt: (x) => x.table }, { label: 'Größe', r: true, fmt: (x) => fmtBytes(x.bytes) },
    ], r.tables, {}));
  }).catch((e) => { const t = document.getElementById('dbinfo'); if (t) setMsg(t, 'err', e.message); });
}

function sectionUpdate(d, body) {
  const u = state.update || {};
  const disabled = !isAdmin();
  const msg = h('div', {});
  const busy = u.status && u.status !== 'idle';
  const check = h('button', { class: 'btn', type: 'button', disabled: disabled || busy, onclick: async () => {
    setMsg(msg, 'info', 'Prüfe auf neue Versionen …');
    try { state.update = await api('POST', '/update/check', { body: {} }); renderSettingsBody(); } catch (e) { setMsg(msg, 'err', e.message); }
  } }, 'Jetzt prüfen');
  const lines = [];
  if (u.latest) {
    lines.push(h('dt', {}, 'Neueste Version'), h('dd', {}, u.latest.version + (u.latest.prerelease ? ' (Vorabversion)' : ''), u.latest.url ? [' · ', h('a', { href: u.latest.url, target: '_blank', rel: 'noopener noreferrer' }, 'Veröffentlichung ansehen')] : null));
    if (u.latest.published_at) lines.push(h('dt', {}, 'Veröffentlicht'), h('dd', {}, u.latest.published_at.slice(0, 10)));
  }
  const install = u.update_available && u.can_install ? h('button', { class: 'btn primary', type: 'button', disabled: disabled || busy, onclick: async () => {
    if (!await dialogConfirm('Update installieren?', `Version ${u.latest.version} wird heruntergeladen und installiert. WinCache startet dabei kurz neu.`, 'Installieren')) return;
    setMsg(msg, 'info', 'Update wird heruntergeladen und installiert …');
    try { const r = await api('POST', '/update/install', { body: {} }); setMsg(msg, 'ok', r.message || 'Update gestartet.'); } catch (e) { setMsg(msg, 'err', e.message); }
  } }, `Auf ${u.latest.version} aktualisieren`) : null;
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'Update'), h('span', { class: 'sub grow' }, `Quelle: GitHub-Repository ${u.repo || ''}`)),
    u.update_available ? message('info', `Version ${u.latest.version} ist verfügbar (installiert: ${u.current}).`) : u.checked_at ? message('ok', `WinCache ${u.current} ist aktuell.`) : message('info', 'Noch nicht auf neue Versionen geprüft.'),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Installiert'), h('dd', {}, u.current),
      lines,
      h('dt', {}, 'Zuletzt geprüft'), h('dd', {}, u.checked_at ? fmtAgo(u.checked_at) : 'noch nie'),
      h('dt', {}, 'Paketart'), h('dd', {}, { deb: 'Debian-Paket', exe: 'Windows-Installer', none: 'nicht erkannt (Update nur zur Information)' }[u.package] || u.package),
      u.status && u.status !== 'idle' ? [h('dt', {}, 'Stand'), h('dd', {}, `${{ checking: 'Prüfung läuft', downloading: 'Download läuft', installing: 'Installation läuft' }[u.status] || u.status}${u.message ? ' – ' + u.message : ''}`)] : null),
    u.last_error ? message('err', u.last_error) : null,
    u.last_result ? message(u.last_result.ok ? 'ok' : 'err', `Letztes Update (${fmtAgo(u.last_result.at)}): ${u.last_result.message}`) : null,
    h('div', { class: 'actions' }, check, install),
    msg));
  body.append(settingsSection('Update-Einstellungen', 'Gilt für Prüfung und Download', [
    { key: 'update_repo', label: 'GitHub-Repository', placeholder: 'Wolken-Group/WinCache', help: 'Format Besitzer/Repository oder die GitHub-Adresse.' },
    { key: 'update_check_hours', label: 'Prüfen alle', type: 'number', min: 0, max: 720, unit: 'Stunden', help: '0 = nicht automatisch prüfen.' },
    { key: 'update_auto', label: 'Updates automatisch installieren', type: 'bool', help: 'Neue Versionen werden nach der Prüfung selbständig installiert.' },
    { key: 'update_notify_only', label: 'Nur benachrichtigen', type: 'bool', help: 'Es wird nie installiert; die Übersicht weist nur auf neue Versionen hin.' },
    { key: 'update_prereleases', label: 'Vorabversionen berücksichtigen', type: 'bool' },
    { key: 'update_token', label: 'GitHub-Zugriffstoken (optional)', type: 'secret', set: !!d.secrets.update_token_set, secretKey: true, help: d.secrets.update_token_set ? 'Ein Token ist gespeichert. Zum Ersetzen neuen Wert eingeben; zum Entfernen „-“ eingeben.' : 'Nur nötig für private Repositories oder höhere Abfragegrenzen. Es genügt Lesezugriff auf „Contents“.' },
    { key: 'update_proxy', label: 'Proxy für Update-Abfragen (optional)', value: d.secrets.update_proxy || '', placeholder: 'http://proxy.firma.example:3128', help: 'Passwörter in der Adresse werden gespeichert, aber nicht wieder angezeigt.' },
    { key: 'update_ca_pem', label: 'Zusätzliche Zertifizierungsstelle (PEM)', type: 'pem', wide: true, help: `Nur nötig, wenn die Verbindung zu GitHub durch einen Proxy mit eigenem Zertifikat läuft. Zurzeit ${fmtInt(u.ca_count || 0)} Zertifikat(e) hinterlegt.` },
    { key: 'update_pubkey_pem', label: 'Öffentlicher Schlüssel für die Signaturprüfung (PEM, optional)', type: 'pem', wide: true, placeholder: '-----BEGIN PUBLIC KEY-----', help: u.signature_required ? 'Signaturprüfung ist AKTIV' + (u.signature_method ? ' (' + u.signature_method + ')' : '') + ': Updates ohne gültige Signatur (SHA256SUMS.sig) werden abgelehnt. Zum Abschalten das Feld leeren.' : 'Leer = keine Signaturprüfung (es gilt nur die Prüfsumme). Jeder gängige Schlüsseltyp (Ed25519, RSA ab 2048 Bit, ECDSA P-256/P-384); das Verfahren ergibt sich aus dem Schlüssel. Hier der öffentliche Teil (z. B. „openssl pkey -in schluessel.pem -pubout“).' },
  ], d));
}

function sectionLogin(d) {
  const s = d.settings;
  const fields = [
    { key: 'admin_listen', label: 'Adresse des Web-Interfaces', placeholder: '0.0.0.0:8080', help: 'Dieselbe Adresse nimmt HTTP und (mit Zertifikat) HTTPS an.' },
    { key: 'admin_https', label: 'HTTPS für das Web-Interface verwenden', type: 'bool', help: 'Benötigt ein Zertifikat (Bereich „HTTPS“). Unverschlüsselte Zugriffe von anderen Rechnern werden dann umgeleitet.' },
    { key: 'login_only_https', label: 'Anmeldung nur über HTTPS erlauben', type: 'bool', help: 'Empfohlen: Kennwörter gehen nie unverschlüsselt durchs Netz. Auf dem Server selbst (localhost) bleibt HTTP erlaubt.' },
    { key: 'login_domain', label: 'Active-Directory-Domäne', placeholder: 'firma.example', help: 'DNS-Name der Domäne. Benutzer melden sich mit ihrem normalen Konto an. Leer lassen = Einrichtungsmodus (nur lokal).' },
    { key: 'login_server', label: 'Domänencontroller (optional)', placeholder: 'dc01.firma.example', help: 'Leer = über DNS ermitteln.' },
    { key: 'login_connection', label: 'Verbindung', type: 'select', options: [['signiert', 'LDAP mit StartTLS (Port 389)'], ['ldaps', 'LDAPS (Port 636)']] },
    { key: 'login_verify_cert', label: 'Zertifikat des Domänencontrollers prüfen', type: 'bool', help: 'Ein Test zeigt, ob das Zertifikat vertrauenswürdig ist. Mit eigener Zertifizierungsstelle muss diese auf dem Server installiert sein.' },
    { key: 'login_admins', label: 'Administratoren', type: 'list', rows: 4, placeholder: 'leer = Domänen- und Organisations-Admins', help: 'Benutzer oder Gruppen, je Zeile (Anmeldename, UPN, DOMÄNE\\Name oder SID). Leer = Mitglieder von „Domänen-Admins“ und „Organisations-Admins“.' },
    { key: 'login_viewers', label: 'Lesezugriff', type: 'list', rows: 4, help: 'Benutzer oder Gruppen, die das Dashboard sehen, aber nichts ändern dürfen.' },
    { key: 'login_idle_minutes', label: 'Abmeldung bei Inaktivität nach', type: 'number', min: 5, max: 1440, unit: 'Minuten' },
    { key: 'login_max_hours', label: 'Höchstdauer einer Sitzung', type: 'number', min: 1, max: 168, unit: 'Stunden' },
  ];
  const extra = (msg, collectAll) => h('button', { class: 'btn', type: 'button', onclick: async () => {
    let body;
    try { body = collectAll(); } catch (e) { setMsg(msg, 'err', e.message); return; }
    setMsg(msg, 'info', 'Verbindung wird geprüft …');
    try {
      const r = await api('POST', '/login/test', { body });
      clear(msg);
      msg.appendChild(message(r.ok ? 'ok' : 'err', r.message));
      if (r.cert_ok === false) msg.appendChild(message('info', `Das Zertifikat des Domänencontrollers ist nicht vertrauenswürdig: ${r.cert_message}`));
      else if (r.cert_ok === true) msg.appendChild(message('ok', 'Das Zertifikat des Domänencontrollers ist vertrauenswürdig.'));
    } catch (e) { setMsg(msg, 'err', e.message); }
  } }, 'Verbindung testen');
  const sec = settingsSection('Web-Interface und Anmeldung', 'Active Directory', fields, d, { beforeSave: true, extra });
  const wrap = h('div', { class: 'stack' }, sec);
  if (!s.login_domain && !s.login_server) wrap.prepend(h('div', { class: 'banner warn' }, h('span', {}, h('b', {}, 'Einrichtungsmodus. '), 'Solange keine Domäne eingetragen ist, kann nur am Server selbst (localhost) auf das Web-Interface zugegriffen werden. Nach dem Speichern wird die Verbindung geprüft und die Anmeldung aktiviert.')));
  if (d.info.emergency_admin_listen || d.info.emergency_no_https || (d.info.emergency_admins || []).length) {
    wrap.append(message('info', 'Der Server wurde mit Notfall-Startparametern gestartet (--admin-listen, --no-https oder --admins). Diese überschreiben die Einstellungen hier, bis WinCache ohne sie neu gestartet wird.'));
  }
  return wrap;
}

function certCard(c) {
  if (!c) return h('p', { class: 'muted' }, 'Es ist kein Zertifikat hinterlegt.');
  return h('dl', { class: 'kv' },
    h('dt', {}, 'Inhaber'), h('dd', {}, c.subject),
    h('dt', {}, 'Aussteller'), h('dd', {}, c.issuer + (c.self_signed ? ' (selbstsigniert)' : '')),
    h('dt', {}, 'Gültig'), h('dd', {}, `${fmtDate(c.not_before)} bis ${fmtDate(c.not_after)}`, c.expired ? h('span', { class: 'status err' }, ' abgelaufen') : null),
    h('dt', {}, 'Namen'), h('dd', {}, (c.names || []).join(', ') || '–'),
    h('dt', {}, 'Fingerabdruck'), h('dd', { class: 'mono' }, c.fingerprint),
    h('dt', {}, 'Quelle'), h('dd', {}, `${c.source}, ${c.chain_len} Zertifikat(e) in der Kette`));
}

function sectionHttps(d, body) {
  const t = state.tls || {};
  const st = t.status || {};
  const src = d.settings.tls_source || 'dashboard';
  const disabled = !isAdmin();
  const msg = h('div', {});
  const reload = async (r) => { state.tls = r; state.settings = await api('GET', '/settings'); renderSettingsBody(); };
  const del = t.dashboard_certificate ? h('button', { class: 'btn danger', type: 'button', disabled, onclick: async () => {
    if (!await dialogConfirm('Zertifikat löschen?', 'Das Zertifikat und der private Schlüssel werden aus der Datenbank entfernt.', 'Löschen', true)) return;
    try { await reload(await api('DELETE', '/tls', { body: {} })); } catch (e) { setMsg(msg, 'err', e.message); }
  } }, 'Gespeichertes Zertifikat löschen') : null;
  const srcName = { dashboard: 'Web-Interface (hochgeladen oder erzeugt)', files: 'PEM-Dateien auf dem Server', store: 'Windows-Zertifikatsspeicher des Computers' }[st.source || src] || src;
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'Aktuelles Zertifikat'), h('span', { class: 'sub grow' }, 'Wird für das Web-Interface und den HTTPS-Port des Cache-Servers verwendet')),
    certCard(t.certificate),
    h('p', { class: 'muted' }, `Quelle: ${srcName}`),
    st.error ? message('err', `Das Zertifikat der Quelle konnte nicht geladen werden${t.certificate ? ' (das bisherige bleibt in Betrieb)' : ''}: ${st.error}`) : null,
    ...(st.warnings || []).map((w) => message('info', w)),
    t.no_https_flag ? message('info', 'WinCache wurde mit --no-https gestartet: HTTPS ist derzeit abgeschaltet.') : null,
    (del && src === 'dashboard') ? h('div', { class: 'actions' }, del) : null, msg));

  const srcFields = [
    { key: 'tls_source', label: 'Zertifikatsquelle', type: 'select', options: [['dashboard', 'Hochladen oder erzeugen im Web-Interface (Standard)'], ['files', 'PEM-Dateien auf dem Server'], ...(t.store_available ? [['store', 'Windows-Zertifikatsspeicher des Computers']] : [])], help: 'Woher WinCache das Zertifikat nimmt. Erneuerte Dateien bzw. Zertifikate werden etwa alle 30 Sekunden erkannt und ohne Neustart übernommen.' },
    { key: 'tls_cert_file', label: 'PEM-Datei: Zertifikat', placeholder: '/etc/ssl/wincache/fullchain.pem  bzw.  C:\\Zertifikate\\cache.pem', help: 'Nur bei Quelle „PEM-Dateien“. Vollständiger Pfad; Zertifikat gefolgt von den Zwischenzertifikaten.' },
    { key: 'tls_key_file', label: 'PEM-Datei: privater Schlüssel', placeholder: 'leer = Schlüssel steht in der Zertifikatsdatei', help: 'Unverschlüsselt. Unter Linux darf die Datei für „Andere“ nicht lesbar sein (chmod 640, Gruppe des Kontos wincache). Das WinCache-Konto muss sie lesen können.' },
    ...(t.store_available ? [{ key: 'tls_store_match', label: 'Zertifikatsspeicher: Fingerabdruck oder Name', placeholder: 'Fingerabdruck (SHA-1/SHA-256) oder z. B. cache.firma.example', help: 'Nur bei Quelle „Zertifikatsspeicher“: Zertifikate mit privatem Schlüssel aus „Eigene Zertifikate“ des Computers. Bei einem Namen wird das gültige Zertifikat mit dem spätesten Ablaufdatum gewählt (Erneuerung). Das Konto „Lokaler Dienst“ braucht Leserecht auf dem Schlüssel: grant-cert-key.ps1 im Installationsordner.' }] : []),
  ];
  body.append(settingsSection('Zertifikatsquelle', 'Standard ist das Web-Interface (Hochladen oder selbstsigniert)', srcFields, d));
  if (src !== 'dashboard') {
    body.append(message('info', 'Hochladen und Erzeugen im Web-Interface sind nur bei der Quelle „Hochladen oder erzeugen im Web-Interface“ möglich.'));
    return;
  }

  // PEM hochladen
  const certTa = h('textarea', { rows: '6', spellcheck: 'false', placeholder: '-----BEGIN CERTIFICATE-----  (Zertifikat, bei Bedarf mit Zwischenzertifikaten)', disabled, 'aria-label': 'Zertifikat (PEM)' });
  const keyTa = h('textarea', { rows: '5', spellcheck: 'false', placeholder: '-----BEGIN PRIVATE KEY-----', disabled, 'aria-label': 'Privater Schlüssel (PEM)' });
  const upMsg = h('div', {});
  const readFile = (input, ta) => input.addEventListener('change', async () => { if (input.files[0]) ta.value = await input.files[0].text(); });
  const certFile = h('input', { type: 'file', accept: '.pem,.crt,.cer', disabled, 'aria-label': 'Zertifikatsdatei' });
  const keyFile = h('input', { type: 'file', accept: '.pem,.key', disabled, 'aria-label': 'Schlüsseldatei' });
  readFile(certFile, certTa); readFile(keyFile, keyTa);
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'Zertifikat hochladen (PEM)'), h('span', { class: 'sub grow' }, 'Zertifikat der eigenen Zertifizierungsstelle')),
    h('div', { class: 'form' },
      h('div', { class: 'field' }, h('label', { class: 'l' }, 'Zertifikat'), certTa, certFile),
      h('div', { class: 'field' }, h('label', { class: 'l' }, 'Privater Schlüssel'), keyTa, keyFile, h('div', { class: 'help' }, 'Unverschlüsselt (PKCS#8 oder RSA/EC-PEM). Wird verschlüsselt in der Datenbank gespeichert.'))),
    h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', disabled, onclick: async () => {
      setMsg(upMsg, 'info', 'Wird geprüft …');
      try { await reload(await api('POST', '/tls/upload', { body: { cert_pem: certTa.value, key_pem: keyTa.value } })); const m = document.getElementById('settings-msg'); if (m) setMsg(m, 'ok', 'Das Zertifikat wurde installiert und gilt sofort.'); } catch (e) { setMsg(upMsg, 'err', e.message); }
    } }, 'Installieren')), upMsg));

  // PFX
  const pfx = h('input', { type: 'file', accept: '.pfx,.p12', disabled, 'aria-label': 'PFX-Datei' });
  const pfxPw = h('input', { type: 'password', autocomplete: 'off', disabled, placeholder: 'Kennwort der PFX-Datei', 'aria-label': 'PFX-Kennwort' });
  const pfxMsg = h('div', {});
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'PFX-Datei hochladen'), h('span', { class: 'sub grow' }, 'Export aus der Windows-Zertifikatsverwaltung')),
    h('div', { class: 'form' }, h('div', { class: 'field' }, h('label', { class: 'l' }, 'Datei'), pfx), h('div', { class: 'field' }, h('label', { class: 'l' }, 'Kennwort'), pfxPw)),
    h('div', { class: 'actions' }, h('button', { class: 'btn primary', type: 'button', disabled, onclick: async () => {
      if (!pfx.files[0]) { setMsg(pfxMsg, 'err', 'Bitte eine PFX-Datei wählen.'); return; }
      setMsg(pfxMsg, 'info', 'Wird geprüft …');
      try {
        const buf = new Uint8Array(await pfx.files[0].arrayBuffer());
        let bin = '';
        for (let i = 0; i < buf.length; i += 0x8000) bin += String.fromCharCode.apply(null, buf.subarray(i, i + 0x8000));
        await reload(await api('POST', '/tls/upload', { body: { pfx_b64: btoa(bin), password: pfxPw.value } }));
        const m = document.getElementById('settings-msg'); if (m) setMsg(m, 'ok', 'Das Zertifikat wurde installiert und gilt sofort.');
      } catch (e) { setMsg(pfxMsg, 'err', e.message); }
    } }, 'Installieren')), pfxMsg));

  // selbstsigniert
  const names = h('textarea', { rows: '3', spellcheck: 'false', disabled, placeholder: 'cache.firma.example\n10.0.0.5', 'aria-label': 'Namen' });
  const days = h('input', { type: 'number', value: '825', min: '1', max: '3650', disabled, 'aria-label': 'Gültigkeit in Tagen' });
  const gMsg = h('div', {});
  if (location.hostname) names.value = location.hostname;
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'Selbstsigniertes Zertifikat erzeugen'), h('span', { class: 'sub grow' }, 'Für Tests; Clients melden eine Zertifikatswarnung')),
    h('div', { class: 'form' },
      h('div', { class: 'field' }, h('label', { class: 'l' }, 'Namen und IP-Adressen'), names, h('div', { class: 'help' }, 'Einer pro Zeile, mindestens einer. Clients müssen den Cache unter einem dieser Namen ansprechen.')),
      h('div', { class: 'field' }, h('label', { class: 'l' }, 'Gültigkeit'), h('div', { class: 'inline' }, days, h('span', { class: 'muted' }, 'Tage')))),
    h('div', { class: 'actions' }, h('button', { class: 'btn', type: 'button', disabled, onclick: async () => {
      setMsg(gMsg, 'info', 'Wird erzeugt …');
      try {
        await reload(await api('POST', '/tls/generate', { body: { names: names.value.split('\n').map((x) => x.trim()).filter(Boolean), days: Number(days.value) || 825 } }));
        const m = document.getElementById('settings-msg'); if (m) setMsg(m, 'ok', 'Das Zertifikat wurde erzeugt und gilt sofort.');
      } catch (e) { setMsg(gMsg, 'err', e.message); }
    } }, 'Erzeugen')), gMsg));
}

function sectionSystem(d, body) {
  const i = d.info;
  const msg = h('div', {});
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'System')),
    h('dl', { class: 'kv' },
      h('dt', {}, 'Version'), h('dd', {}, state.session.version),
      h('dt', {}, 'Datenverzeichnis'), h('dd', { class: 'mono' }, i.data_dir),
      h('dt', {}, 'Cache-Verzeichnis'), h('dd', { class: 'mono' }, i.cache_dir),
      h('dt', {}, 'Datenbank'), h('dd', {}, `${i.database} · ${i.database_version}`),
      h('dt', {}, 'Paketart'), h('dd', {}, { deb: 'Debian-Paket', exe: 'Windows-Installer', none: 'nicht erkannt' }[i.package] || i.package)),
    i.restart_required ? message('info', 'Ein Neustart ist nötig, damit das geänderte Cache-Verzeichnis gilt.') : null));
  body.append(h('section', { class: 'card' },
    h('header', {}, h('h2', {}, 'Neustart'), h('span', { class: 'sub grow' }, 'Beendet WinCache; der Dienst startet automatisch wieder')),
    h('p', { class: 'muted' }, 'Laufende Downloads werden abgebrochen; Clients wiederholen sie automatisch. Einstellungen müssen dafür nicht neu gestartet werden – sie gelten sofort, mit Ausnahme des Cache-Verzeichnisses.'),
    h('div', { class: 'actions' }, h('button', { class: 'btn danger', type: 'button', disabled: !isAdmin(), onclick: async () => {
      if (!await dialogConfirm('WinCache neu starten?', 'Der Dienst wird beendet und vom System neu gestartet. Das Web-Interface ist dabei kurz nicht erreichbar.', 'Neu starten', true)) return;
      try { await api('POST', '/restart', { body: {} }); setMsg(msg, 'ok', 'Neustart angefordert. Die Seite lädt in wenigen Sekunden neu …'); setTimeout(() => location.reload(), 6000); } catch (e) { setMsg(msg, 'err', e.message); }
    } }, 'Jetzt neu starten')), msg));
}

// ---------------------------------------------------------------------------
// Start
// ---------------------------------------------------------------------------

try {
  const t = localStorage.getItem('wc-theme');
  if (t === 'dark' || t === 'light') document.documentElement.setAttribute('data-theme', t);
} catch (e) { /* ignorieren */ }
boot();
