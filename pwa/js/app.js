import { $, $$, h, clear } from './dom.js';
import { getToken, setToken, getConn } from './api.js';
import { initScan } from './scan.js';
import { initPassword } from './password.js';
import { initHealth } from './health.js';
import { initAlerts } from './alerts.js';
import { initOverview } from './overview.js';
import { clearHistory } from './history.js';

const SCREENS = {
  home: ['Overview', 'Aegis personal security console'],
  scan: ['Link & QR protection', 'Check links, messages and QR codes before opening'],
  password: ['Password vault', 'Strength and breach exposure, checked privately'],
  health: ['Device & network health', 'Your posture score and network check'],
  alerts: ['Security alerts', 'Events from your VPS and laptop agents'],
};
const ALIASES = { hygiene: 'health' };

let current = 'home';
const go = (name) => showTab(name);
const openSettings = () => { $('#set-token').value = getToken(); $('#settings').showModal(); };

const scan = initScan({ onChecked: () => { if (current === 'home') home.rerender(); } });
initPassword();
const health = initHealth({ onChange: () => { if (current === 'home') home.rerender(); } });
const alerts = initAlerts({ onLoaded: () => home.rerender() });
const home = initOverview({ go, openSettings });

function showTab(name) {
  name = ALIASES[name] || name;
  if (!SCREENS[name]) name = 'home';
  current = name;
  for (const t of Object.keys(SCREENS)) $(`#tab-${t}`).hidden = t !== name;
  for (const b of $$('.nav button')) {
    if (b.dataset.tab === name) b.setAttribute('aria-current', 'page'); else b.removeAttribute('aria-current');
  }
  $('#screen-title').textContent = SCREENS[name][0];
  $('#screen-sub').textContent = SCREENS[name][1];
  scrollTo(0, 0);
  if (name === 'home') home.load();
  if (name === 'health') health.paint();
  if (name === 'scan') scan.renderHistory();
  if (name === 'alerts') alerts.load().then(() => alerts.markSeen());
}
for (const b of $$('.nav button')) b.addEventListener('click', () => showTab(b.dataset.tab));

// ---- connection chip
const CONN = {
  unknown: ['mute', 'Checking…'], ok: ['ok', 'Connected'], cached: ['warn', 'Offline copy'], offline: ['warn', 'Offline'],
  auth: ['bad', 'Token needed'], error: ['bad', 'Server error'],
};
function paintConn() {
  const [tone, text] = CONN[getConn()] || CONN.unknown;
  $('#conn-chip').className = `chip t-${tone}`;
  $('#conn-label').textContent = text;
}
addEventListener('msc:conn', () => { paintConn(); if (current === 'home') { /* Home repaints after its own load */ } });
paintConn();

// ---- settings
const dlg = $('#settings'), tokenInput = $('#set-token');
$('#settings-btn').addEventListener('click', openSettings);
dlg.addEventListener('close', () => {
  if (dlg.returnValue === 'save') { setToken(tokenInput.value.trim()); home.load(); alerts.load(); }
  if (dlg.returnValue === 'clear') {
    for (const k of ['msc_history', 'msc_hygiene', 'msc_alerts_seen']) { try { localStorage.removeItem(k); } catch { /* ignore */ } }
    clearHistory(); location.reload();
  }
  tokenInput.value = '';
});

// ---- offline banner
const offline = $('#offline-banner');
const syncOnline = () => { offline.hidden = navigator.onLine; };
addEventListener('online', () => { syncOnline(); if (current === 'home') home.load(); }); addEventListener('offline', syncOnline); syncOnline();

// ---- shortcuts (?tab=…) and Android "Share to app" (?url=…&text=…)
const q = new URLSearchParams(location.search);
const shared = [q.get('url'), q.get('text'), q.get('title')].filter(Boolean).join('\n').slice(0, 4000);
if (shared) {
  showTab('scan');
  $('#scan-input').value = shared;
  window.__msc_scan?.(shared);
} else {
  showTab(q.get('tab') || 'home');
}
if (q.toString()) history.replaceState(null, '', '/');   // don't leave shared content in the address bar/history
alerts.updateBadge();
if (current !== 'alerts') alerts.load();   // fills the badge + primes the offline cache

// ---- service worker + update prompt
if ('serviceWorker' in navigator) {
  navigator.serviceWorker.register('/sw.js').then((reg) => {
    const prompt = () => { $('#update-banner').hidden = false; };
    if (reg.waiting && navigator.serviceWorker.controller) prompt();
    reg.addEventListener('updatefound', () => {
      const nw = reg.installing;
      nw?.addEventListener('statechange', () => { if (nw.state === 'installed' && navigator.serviceWorker.controller) prompt(); });
    });
    $('#reload-btn').addEventListener('click', () => reg.waiting?.postMessage('SKIP_WAITING'));
  }).catch(() => { /* e.g. insecure context: the app still works, just not offline */ });
  let reloading = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => {
    if (reloading || !document.querySelector('#update-banner:not([hidden])')) return;
    reloading = true; location.reload();
  });
}
