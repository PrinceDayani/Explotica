// Explotica dashboard front-end. Served from the app itself (CSP: script-src 'self').
//
// XSS protection: ALL scan data is untrusted. It is only ever inserted as
// text nodes (el()/textContent) — never parsed as HTML — and links are only
// created for http(s) URLs.
'use strict';

const TOKEN = (document.querySelector('meta[name="explotica-token"]') || {}).content || '';
const LAUNCH_ENABLED = ((document.querySelector('meta[name="explotica-launch"]') || {}).content) === '1';

// Safe URL — only allow http/https; block javascript: data: etc.
function safeUrl(u) {
  if (!u) return '';
  try {
    const url = new URL(String(u));
    if (url.protocol === 'http:' || url.protocol === 'https:') return url.href;
  } catch (e) { /* not a URL */ }
  return '';
}

// Build elements safely: attributes via setAttribute, children as text nodes.
function el(tag, attrs, ...children) {
  const e = document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v == null) continue;
    if (k === 'className') e.className = v;
    else if (k === 'href') { const u = safeUrl(v); if (u) e.href = u; }
    else if (k.startsWith('on') && typeof v === 'function') e.addEventListener(k.slice(2), v);
    else e.setAttribute(k, String(v));
  }
  for (const c of children) {
    if (c == null || c === false) continue;
    e.appendChild(typeof c === 'string' || typeof c === 'number'
      ? document.createTextNode(String(c)) : c);
  }
  return e;
}

function fmtNum(n, digits) {
  return (typeof n === 'number' && isFinite(n)) ? n.toFixed(digits) : '?';
}

// All API calls carry the per-server token (required by the server).
async function api(path, opts) {
  opts = opts || {};
  const headers = Object.assign({'X-Explotica-Token': TOKEN}, opts.headers || {});
  const init = {method: opts.method || 'GET', headers, credentials: 'same-origin',
                cache: 'no-store'};
  if (opts.body !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(opts.body);
  }
  const r = await fetch(path, init);
  let data = null;
  try { data = await r.json(); } catch (e) { data = null; }
  return {ok: r.ok, status: r.status, data};
}

function detailText(data, status) {
  if (!data) return 'error ' + status;
  const d = data.detail;
  if (typeof d === 'string') return d;
  if (d != null) return JSON.stringify(d);
  return 'error ' + status;
}

let CY = null;          // current cytoscape instance
let PROFILES = {};      // {key: {label, desc, active_checks, active_checks_safe}}
let SEL_PROFILE = 'quick';
let CURRENT_JOB = null; // id of the job whose results are on screen
let SCAN = null;

function severityOfHost(h) {
  let worst = 'none';
  const order = {critical: 4, high: 3, medium: 2, low: 1, none: 0};
  for (const p of h.ports || []) {
    for (const c of p.cves || []) {
      const s = String(c.severity || 'none').toLowerCase();
      if ((order[s] || 0) > (order[worst] || 0)) worst = s;
    }
  }
  return worst;
}

function color(sev) {
  return ({critical: '#ff3b30', high: '#ff9500', medium: '#ffcc00', low: '#34c759'}[sev]) || '#8b949e';
}

function renderStats(scan) {
  const counts = {critical: 0, high: 0, medium: 0, low: 0, kev: 0};
  let tcp = 0, udp = 0, exploits = 0;
  for (const h of scan.hosts || []) {
    for (const p of h.ports || []) {      // server sends OPEN ports only
      if (String(p.protocol || 'tcp').toLowerCase() === 'udp') udp++; else tcp++;
      exploits += (p.exploits || []).length;
      for (const c of p.cves || []) {
        const s = String(c.severity || '').toLowerCase();
        if (counts[s] !== undefined) counts[s]++;
        if (c.in_kev) counts.kev++;
      }
    }
  }
  const stats = [
    [(scan.hosts || []).length, 'Hosts', ''],
    [tcp + ' / ' + udp, 'Open TCP / UDP', ''],
    [counts.critical, 'Critical', 'crit'],
    [counts.high, 'High', 'high'],
    [counts.medium, 'Medium', 'med'],
    [counts.kev, 'KEV', 'kev'],
    [exploits, 'Exploits', ''],
    [scan.duration_s != null ? fmtNum(scan.duration_s, 1) + 's' : '?', 'Duration', ''],
  ];
  const box = document.getElementById('stats');
  box.replaceChildren();
  for (const [n, label, cls] of stats) {
    box.appendChild(el('div', {className: 'stat'},
      el('div', {className: 'stat-num' + (cls ? ' ' + cls : '')}, String(n)),
      el('div', {className: 'stat-label'}, label)));
  }
  document.getElementById('header-meta').textContent =
    `target: ${scan.target || '?'} · started ${scan.started_at || '?'} · v${scan.scanner_version || '?'}`;
}

function renderNotices(scan) {
  const box = document.getElementById('notices');
  box.replaceChildren();
  const notices = scan.notices || [];
  if (!notices.length) return;
  box.appendChild(el('div', {className: 'panel-title'},
    `Notices (${notices.length}) — results may be incomplete`));
  for (const n of notices) {
    const lvl = ['error', 'warning', 'info'].includes(n.level) ? n.level : 'warning';
    box.appendChild(el('div', {className: 'notice ' + lvl},
      `[${lvl}] ${n.source || ''}: ${n.message || ''}` + (n.count > 1 ? ` (x${n.count})` : '')));
  }
}

function renderExtras(scan) {
  const box = document.getElementById('extras');
  box.replaceChildren();
  const extras = scan.extra_summary || [];
  const more = [];
  if (scan.has_dns) more.push('DNS');
  if (scan.has_osint) more.push('OSINT');
  if (scan.has_netfabric) more.push('network fabric');
  if (!extras.length && !more.length) return;
  box.appendChild(el('div', {className: 'panel-title'}, 'Additional findings'));
  for (const x of extras) {
    box.appendChild(el('div', {className: 'extra'}, `• ${x.title} (${x.count})`));
  }
  if (more.length) box.appendChild(el('div', {className: 'extra'}, '• ' + more.join(', ') + ' data'));
  box.appendChild(el('div', {className: 'extra dim'},
    'Full details: HTML/Markdown report (`report html <file>` in the shell, or --report-html).'));
}

function showHost(h) {
  const detail = document.getElementById('detail');
  detail.replaceChildren();
  detail.appendChild(el('h3', {}, h.ip || ''));
  if (h.hostname) detail.appendChild(el('div', {className: 'row'}, 'hostname: ', el('code', {}, h.hostname)));
  if (h.mac) detail.appendChild(el('div', {className: 'row'}, 'MAC: ', el('code', {}, h.mac)));
  if (h.vendor) detail.appendChild(el('div', {className: 'row'}, 'vendor: ' + h.vendor));
  if (h.os_hint) {
    detail.appendChild(el('div', {className: 'row'},
      `OS: ${h.os_hint.os_family || '?'} (${h.os_hint.hops_estimate != null ? h.os_hint.hops_estimate : '?'}h, TTL=${h.ttl != null ? h.ttl : '?'})`));
  }
  if (h.shodan) {
    detail.appendChild(el('div', {className: 'row'},
      `Shodan: ${h.shodan.ports} ports, ${h.shodan.vulns} CVEs, tags: ${(h.shodan.tags || []).join(', ')}`));
  }
  if ((h.udp_services || []).length) {
    detail.appendChild(el('div', {className: 'row'}, 'UDP intel: ' + h.udp_services.join(', ')));
  }
  if (h.hidden_ports) {
    detail.appendChild(el('div', {className: 'row dim'}, `${h.hidden_ports} closed/filtered port(s) not shown`));
  }
  if (!(h.ports || []).length) detail.appendChild(el('div', {className: 'row dim'}, 'no open ports'));

  for (const p of h.ports || []) {
    const h3 = el('h3', {}, `port ${p.number}/${p.protocol || 'tcp'}`);
    if (p.service) {
      h3.appendChild(document.createTextNode(' '));
      h3.appendChild(el('span', {className: 'pill svc'}, p.service + (p.iana_guess ? '?' : '')));
    }
    if (p.product_name) {
      h3.appendChild(document.createTextNode(' '));
      h3.appendChild(el('code', {}, `${p.product_name} ${p.product_version || ''}`.trim()));
    }
    detail.appendChild(h3);
    if (p.banner) detail.appendChild(el('div', {className: 'row banner'}, String(p.banner).substring(0, 180)));
    if (p.cves && p.cves.length) {
      const list = el('div', {className: 'cve-list'});
      const sorted = [...p.cves].sort((a, b) =>
        (b.in_kev ? 1 : 0) - (a.in_kev ? 1 : 0)
        || (b.epss_score || 0) - (a.epss_score || 0)
        || (b.cvss || 0) - (a.cvss || 0));
      for (const c of sorted.slice(0, 15)) {
        const sev = String(c.severity || 'unknown').toLowerCase().replace(/[^a-z]/g, '');
        const row = el('div', {className: 'cve'});
        row.appendChild(el('span', {className: 'pill ' + sev}, `${sev.toUpperCase()} ${fmtNum(c.cvss, 1)}`));
        row.appendChild(document.createTextNode(' '));
        row.appendChild(el('code', {}, c.id || ''));
        if (c.in_kev) { row.appendChild(document.createTextNode(' ')); row.appendChild(el('span', {className: 'kev'}, 'KEV')); }
        if (c.epss_score) { row.appendChild(document.createTextNode(' ')); row.appendChild(el('small', {}, `EPSS=${fmtNum(c.epss_score, 2)}`)); }
        list.appendChild(row);
      }
      if (p.cves.length > 15) list.appendChild(el('div', {className: 'cve dim'}, `+${p.cves.length - 15} more`));
      detail.appendChild(list);
    }
    if (p.exploits && p.exploits.length) {
      const row = el('div', {className: 'row'}, p.exploits.length + ' exploit(s): ');
      for (const ex of p.exploits.slice(0, 5)) {
        const label = 'EDB-' + (ex.edb_id || '?');
        const u = safeUrl(ex.url);
        row.appendChild(u ? el('a', {href: u, target: '_blank', rel: 'noopener noreferrer', className: 'exploit'}, label)
                          : el('span', {}, label));
        row.appendChild(document.createTextNode(' '));
      }
      detail.appendChild(row);
    }
  }
}

function buildGraph(scan) {
  const nodes = [];
  const edges = [];
  const seen = new Set();
  for (const h of scan.hosts || []) {
    const hostId = 'h:' + h.ip;
    if (seen.has(hostId)) continue;
    seen.add(hostId);
    nodes.push({data: {id: hostId, label: h.ip, severity: severityOfHost(h), host: h,
                       ports: (h.ports || []).length}, classes: 'host'});
    for (const p of h.ports || []) {
      // protocol in the id: TCP/53 and UDP/53 are different services.
      const portId = `p:${h.ip}:${p.protocol || 'tcp'}/${p.number}`;
      if (seen.has(portId)) continue;
      seen.add(portId);
      nodes.push({data: {id: portId,
                         label: String(p.number) + (String(p.protocol).toLowerCase() === 'udp' ? 'u' : '')
                                + (p.service ? '/' + p.service : ''),
                         kind: 'port', cves: (p.cves || []).length}, classes: 'port'});
      edges.push({data: {id: 'e:' + portId, source: hostId, target: portId}});
    }
  }
  return {nodes, edges};
}

function renderHostList(scan) {
  // Fallback when the graph library is unavailable.
  const g = document.getElementById('graph');
  let box = document.getElementById('hostlist');
  if (!box) { box = el('div', {id: 'hostlist'}); g.appendChild(box); }
  box.replaceChildren(el('div', {className: 'dim'}, 'Graph library unavailable — showing a host list.'));
  for (const h of scan.hosts || []) {
    box.appendChild(el('div', {className: 'hostrow', onclick: () => showHost(h)},
      `${h.ip}  ${h.hostname || ''}  (${(h.ports || []).length} open)`));
  }
}

function renderGraph(scan) {
  if (typeof window.cytoscape !== 'function') { renderHostList(scan); return; }
  const {nodes, edges} = buildGraph(scan);
  if (CY) { CY.destroy(); CY = null; }
  CY = window.cytoscape({
    container: document.getElementById('graph'),
    elements: {nodes, edges},
    style: [
      {selector: 'node.host', style: {
        'background-color': ele => color(ele.data('severity')),
        'label': 'data(label)',
        'text-valign': 'bottom', 'text-margin-y': 6,
        'color': '#e6edf3', 'font-size': 11,
        'width': ele => 18 + Math.sqrt(ele.data('ports') || 1) * 4,
        'height': ele => 18 + Math.sqrt(ele.data('ports') || 1) * 4,
        'border-width': 2, 'border-color': '#0d1117'}},
      {selector: 'node.port', style: {
        'background-color': '#30363d', 'shape': 'rectangle', 'width': 34, 'height': 16,
        'label': 'data(label)', 'font-size': 8, 'color': '#e6edf3', 'text-valign': 'center'}},
      {selector: 'edge', style: {'line-color': '#30363d', 'width': 1, 'opacity': 0.4, 'curve-style': 'bezier'}},
      {selector: 'node:selected', style: {'border-color': '#58a6ff', 'border-width': 4}},
    ],
    layout: {name: 'cose', animate: false, idealEdgeLength: 80, nodeRepulsion: 5000},
  });
  CY.on('tap', 'node.host', evt => showHost(evt.target.data('host')));
  CY.fit();
}

function wireSearch() {
  document.getElementById('search').addEventListener('input', e => {
    if (!CY) return;
    const q = e.target.value.toLowerCase();
    if (!q) { CY.elements().style('opacity', 1); return; }
    CY.nodes('.host').forEach(n => {
      const h = n.data('host');
      const matchIP = String(h.ip || '').toLowerCase().includes(q);
      const matchName = String(h.hostname || '').toLowerCase().includes(q);
      const matchCVE = (h.ports || []).some(p => (p.cves || []).some(c => String(c.id || '').toLowerCase().includes(q)));
      const show = matchIP || matchName || matchCVE;
      n.style('opacity', show ? 1 : 0.15);
      n.connectedEdges().style('opacity', show ? 0.6 : 0.05);
      n.connectedEdges().targets().style('opacity', show ? 1 : 0.15);
    });
  });
}

async function reload() {
  let res;
  try { res = await api('/api/scan'); } catch (e) { return; }
  const empty = document.getElementById('empty');
  if (!res.ok || !res.data) {
    SCAN = null;
    empty.firstElementChild.textContent = 'No scan loaded yet.';
    empty.classList.add('show');
    document.getElementById('header-meta').textContent =
      res.status === 403 ? detailText(res.data, res.status) : 'no scan loaded';
    return;
  }
  SCAN = res.data;
  renderStats(SCAN);
  renderNotices(SCAN);
  renderExtras(SCAN);
  document.getElementById('detail').replaceChildren(el('em', {}, 'Click a host to see details'));
  if (!(SCAN.hosts || []).length) {
    if (CY) { CY.destroy(); CY = null; }
    empty.classList.add('show');
    empty.firstElementChild.textContent = 'This scan found no hosts.';
    return;
  }
  empty.classList.remove('show');
  renderGraph(SCAN);
}

// ── Launch modal ──────────────────────────────────────────────────────────
function currentChecks() {
  const meta = PROFILES[SEL_PROFILE] || {};
  const safe = document.getElementById('safe-mode').checked;
  return (safe ? meta.active_checks_safe : meta.active_checks) || [];
}

function renderAuthBox() {
  const checks = currentChecks();
  const box = document.getElementById('authbox');
  const list = document.getElementById('auth-checks');
  list.replaceChildren();
  for (const c of checks) list.appendChild(el('li', {}, c));
  box.classList.toggle('hidden', checks.length === 0);
  document.getElementById('authorized').checked = false;
}

function openModal() {
  if (!LAUNCH_ENABLED) return;
  document.getElementById('modal-err').textContent = '';
  renderAuthBox();
  document.getElementById('modal-bg').classList.add('show');
  document.getElementById('target').focus();
}
function closeModal() {
  document.getElementById('modal-bg').classList.remove('show');
}

function renderProfiles() {
  const box = document.getElementById('profiles');
  box.replaceChildren();
  for (const [key, meta] of Object.entries(PROFILES)) {
    const n = (meta.active_checks || []).length;
    const tier = n ? `${n} active check(s) — needs authorization` : 'passive (no extra probes)';
    box.appendChild(el('div', {className: 'profile' + (key === SEL_PROFILE ? ' sel' : ''),
                               onclick: () => { SEL_PROFILE = key; renderProfiles(); renderAuthBox(); }},
      el('div', {className: 'pname'}, meta.label || key),
      el('div', {className: 'pdesc'}, meta.desc || ''),
      el('div', {className: 'ptier'}, tier)));
  }
}

async function launch() {
  const target = document.getElementById('target').value.trim();
  const aggressive = document.getElementById('aggressive').checked;
  const safe_mode = document.getElementById('safe-mode').checked;
  const checks = currentChecks();
  const authorized = document.getElementById('authorized').checked;
  const errBox = document.getElementById('modal-err');
  errBox.textContent = '';
  if (checks.length && !authorized) {
    errBox.textContent = 'Confirm that you are authorized to run the listed active checks.';
    return;
  }
  const btn = document.getElementById('launch-scan');
  btn.disabled = true;
  try {
    const r = await api('/api/scan', {method: 'POST',
      body: {target, profile: SEL_PROFILE, aggressive, safe_mode, authorized: checks.length ? authorized : false}});
    if (!r.ok) { errBox.textContent = detailText(r.data, r.status); return; }
    closeModal();
    pollJobs();
  } catch (e) {
    errBox.textContent = String(e);
  } finally {
    btn.disabled = false;
  }
}

// ── Jobs ──────────────────────────────────────────────────────────────────
function fmtElapsed(j) {
  const end = j.ended_at || (Date.now() / 1000);
  const s = Math.max(0, Math.round(end - j.started_at));
  return s >= 60 ? `${Math.floor(s / 60)}m${s % 60}s` : s + 's';
}

async function cancelJob(id) {
  const r = await api(`/api/jobs/${encodeURIComponent(id)}/cancel`, {method: 'POST', body: {}});
  if (!r.ok) alert(detailText(r.data, r.status));
  pollJobs();
}

async function viewJob(id) {
  const r = await api(`/api/jobs/${encodeURIComponent(id)}/view`, {method: 'POST', body: {}});
  if (!r.ok) { alert(detailText(r.data, r.status)); return; }
  CURRENT_JOB = id;
  await reload();
  pollJobs();
}

let JOBS_TIMER = null;

async function pollJobs() {
  let res;
  try { res = await api('/api/jobs'); } catch (e) { return; }
  if (!res.ok || !Array.isArray(res.data)) return;
  const jobs = res.data;
  const box = document.getElementById('jobs');
  box.replaceChildren();
  let anyActive = false;
  let current = null;
  for (const j of jobs) {
    if (j.current) current = j.id;
    const active = j.state === 'running' || j.state === 'queued';
    if (active) anyActive = true;
    const flags = [j.safe_mode ? 'safe-mode' : '', j.aggressive ? 'aggressive' : ''].filter(Boolean).join(', ');
    const card = el('div', {className: 'job' + (j.current ? ' current' : '')},
      el('div', {className: 'jhead'},
        el('code', {}, j.target),
        el('span', {className: 'jstate ' + j.state}, j.cancel_requested && active ? 'cancelling' : j.state)),
      el('div', {className: 'dim'},
        `${(PROFILES[j.profile] && PROFILES[j.profile].label) || j.profile} · ${fmtElapsed(j)}` + (flags ? ` · ${flags}` : '')));
    if (j.host_count != null && (j.state === 'done' || j.has_result)) {
      card.appendChild(el('div', {className: j.host_count ? '' : 'jwarn'},
        j.host_count ? `${j.host_count} host(s) found` : 'No hosts found — current view kept'));
    }
    if (j.warning) card.appendChild(el('div', {className: 'jwarn'}, j.warning));
    if (j.error) card.appendChild(el('div', {className: 'jerr'}, j.error));
    const actions = el('div', {className: 'jactions'});
    if (active && !j.cancel_requested && LAUNCH_ENABLED) {
      actions.appendChild(el('button', {className: 'btn small danger', type: 'button',
                                        onclick: () => cancelJob(j.id)}, 'Cancel'));
    }
    if (j.has_result && !j.current && LAUNCH_ENABLED) {
      actions.appendChild(el('button', {className: 'btn small secondary', type: 'button',
                                        onclick: () => viewJob(j.id)}, 'View'));
    }
    if (j.current) actions.appendChild(el('span', {className: 'dim'}, 'on screen'));
    if (actions.childNodes.length) card.appendChild(actions);
    if (j.tail && (j.state === 'failed' || j.state === 'cancelled' || j.warning)) {
      card.appendChild(el('details', {}, el('summary', {}, 'scan output'), el('pre', {}, j.tail)));
    }
    box.appendChild(card);
  }
  if (current && current !== CURRENT_JOB) {
    CURRENT_JOB = current;
    reload();
  }
  if (anyActive) {
    if (!JOBS_TIMER) JOBS_TIMER = setInterval(pollJobs, 2000);
  } else if (JOBS_TIMER) {
    clearInterval(JOBS_TIMER); JOBS_TIMER = null;
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  if (!LAUNCH_ENABLED) {
    document.getElementById('new-scan').classList.add('hidden');
    document.getElementById('empty-launch').classList.add('hidden');
  }
  try {
    const r = await api('/api/profiles');
    if (r.ok && r.data) PROFILES = r.data;
  } catch (e) { /* keep empty */ }
  if (!PROFILES[SEL_PROFILE]) SEL_PROFILE = Object.keys(PROFILES)[0] || 'quick';
  renderProfiles();
  wireSearch();
  document.getElementById('new-scan').addEventListener('click', openModal);
  document.getElementById('empty-launch').addEventListener('click', openModal);
  document.getElementById('cancel-modal').addEventListener('click', closeModal);
  document.getElementById('launch-scan').addEventListener('click', launch);
  document.getElementById('safe-mode').addEventListener('change', renderAuthBox);
  document.getElementById('target').addEventListener('keydown', e => { if (e.key === 'Enter') launch(); });
  await reload();
  await pollJobs();
});
