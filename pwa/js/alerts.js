import { api } from './api.js';
import { h, icon, clear, $ } from './dom.js';
import { chip, tile, ago, emptyState } from './ui.js';

const SEEN_KEY = 'msc_alerts_seen';
export const getSeen = () => { try { return Number(localStorage.getItem(SEEN_KEY) || 0); } catch { return 0; } };
const setSeen = (n) => { try { localStorage.setItem(SEEN_KEY, String(n)); } catch { /* ignore */ } };
export { ago };

const SEV = {
  critical: { tone: 'bad', ic: 'shield-alert' }, high: { tone: 'bad', ic: 'shield-alert' },
  medium: { tone: 'warn', ic: 'warn' }, low: { tone: 'ok', ic: 'info' }, info: { tone: 'info', ic: 'info' },
};
export const sevInfo = (s) => SEV[s] || SEV.info;
const FILTERS = [['all', 'All', () => true], ['urgent', 'Critical & high', (a) => ['critical', 'high'].includes(a.severity)],
  ['medium', 'Medium', (a) => a.severity === 'medium'], ['low', 'Low & info', (a) => ['low', 'info'].includes(a.severity)]];

export function initAlerts({ onLoaded } = {}) {
  const list = $('#al-list'), status = $('#al-status'), badge = $('#al-badge'), sum = $('#al-summary'), filt = $('#al-filters');
  let latest = [], current = 'all';

  function renderFilters() {
    clear(filt);
    for (const [id, label] of FILTERS) {
      const b = h('button', { type: 'button', class: 'filter', 'aria-pressed': String(id === current) }, label);
      b.addEventListener('click', () => { current = id; renderFilters(); renderList(); });
      filt.append(b);
    }
  }
  function renderSummary() {
    clear(sum);
    const n = (f) => latest.filter(f).length;
    sum.append(
      tile({ label: 'Critical', value: n((a) => a.severity === 'critical'), tone: n((a) => a.severity === 'critical') ? 'bad' : '', ic: 'shield-alert' }),
      tile({ label: 'High', value: n((a) => a.severity === 'high'), tone: n((a) => a.severity === 'high') ? 'bad' : '', ic: 'warn' }),
      tile({ label: 'Medium', value: n((a) => a.severity === 'medium'), tone: n((a) => a.severity === 'medium') ? 'warn' : '', ic: 'activity' }),
      tile({ label: 'Low / info', value: n((a) => ['low', 'info'].includes(a.severity)), ic: 'info' }));
  }
  function renderList() {
    clear(list);
    const f = FILTERS.find((x) => x[0] === current)[2];
    const items = latest.filter(f);
    if (!items.length) {
      list.append(h('li', {}, emptyState('shield-check', latest.length ? 'Nothing in this filter' : 'No alerts yet', latest.length ? 'Try another filter.' : 'Events from your VPS and laptop agents will appear here.')));
      return;
    }
    for (const a of items) {
      const sev = ['info', 'low', 'medium', 'high', 'critical'].includes(a.severity) ? a.severity : 'info';
      const { tone, ic } = sevInfo(sev);
      list.append(h('li', { class: `alert sev-${sev}` },
        h('span', { class: `row-ic t-${tone}` }, icon(ic)),
        h('div', {},
          h('div', { class: 'alert-meta' }, chip(sev, tone), h('span', { text: a.source }), h('span', { text: ago(a.ts) })),
          h('div', { class: 'alert-title', text: a.title }),
          a.detail ? h('div', { class: 'alert-detail', text: a.detail }) : null)));
    }
  }
  function updateBadge() {
    const seen = getSeen();
    const n = latest.filter((a) => a.id > seen && ['high', 'critical'].includes(a.severity)).length;
    badge.hidden = n === 0; badge.textContent = String(n);
  }
  async function load() {
    status.textContent = 'Loading…';
    const r = await api('/api/alerts?limit=50');
    if (!r.ok) {
      status.textContent = r.offline ? 'Offline and no saved copy yet.' : r.status === 401 ? 'Set your API token in Settings.' : `Could not load alerts (HTTP ${r.status}).`;
      return;
    }
    latest = r.data.alerts;
    renderSummary(); renderList(); updateBadge();
    status.textContent = r.fromCache ? 'Offline copy — may be out of date.' : `Updated ${new Date().toLocaleTimeString()}`;
    onLoaded?.(latest);
  }
  renderFilters(); renderSummary(); renderList();
  $('#al-refresh').addEventListener('click', load);
  setInterval(() => { if (!document.hidden && !$('#tab-alerts').hidden) load(); }, 60_000);
  return { load, updateBadge, markSeen() { if (latest.length) setSeen(Math.max(...latest.map((a) => a.id))); updateBadge(); } };
}
