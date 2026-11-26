import { api } from './api.js';
import { h, icon, clear, $ } from './dom.js';
import { ring, chip } from './ui.js';
import { GROUPS, loadState, saveState, score, rating } from './posture.js';

export function initHealth({ onChange } = {}) {
  const list = $('#hy-list'), state = loadState();
  const groupChips = {};

  function paint() {
    const sc = score(state), rt = rating(sc.pct);
    const ringBox = $('#hy-ring'); clear(ringBox);
    ringBox.append(ring({ value: sc.pct, size: 128, stroke: 11, tone: rt.tone, num: `${sc.pct}`, cap: 'posture' }));
    $('#hy-rating').textContent = rt.label;
    $('#hy-summary').textContent = `${sc.done} of ${sc.total} protections in place. Higher-impact items count more.`;
    const gp = $('#hy-groups-progress'); clear(gp);
    for (const g of sc.byGroup) {
      const bar = h('i', {}); bar.style.width = `${g.pct}%`;
      gp.append(h('div', { class: 'gp' }, h('div', { class: 'gp-top' }, h('span', { text: g.title }), h('span', { text: `${g.done}/${g.total}` })), h('div', { class: 'meterbar' }, bar)));
      const c = groupChips[g.id]; if (c) { c.textContent = `${g.done}/${g.total}`; c.className = `chip t-${g.done === g.total ? 'ok' : 'mute'}`; }
    }
  }

  for (const g of GROUPS) {
    const gc = h('span', { class: 'chip t-mute' }); groupChips[g.id] = gc;
    const card = h('div', { class: 'card group' }, h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon(g.icon), g.title), gc));
    for (const [id, label, why, w] of g.items) {
      const cb = h('input', { type: 'checkbox', id: `hy-${id}` });
      cb.checked = !!state[id];
      cb.addEventListener('change', () => { state[id] = cb.checked; saveState(state); paint(); onChange?.(); });
      card.append(h('label', { class: 'check', for: `hy-${id}` },
        h('span', { class: 'check-text' }, h('b', { text: label }), h('small', { text: why })),
        h('span', { class: 'w', text: ['', 'low', 'med', 'high'][w] }),
        h('span', { class: 'switch' }, cb, h('span', {}))));
    }
    list.append(card);
  }
  paint();

  // ---- network check
  const out = $('#ip-out');
  const row = (k, v) => out.append(h('dt', { text: k }), h('dd', { text: v }));
  $('#ip-btn').addEventListener('click', async () => {
    clear(out); row('Status', 'Checking…');
    const [mine, cf] = await Promise.all([api('/api/whoami'), cloudflareTrace()]);
    clear(out);
    const serverIp = mine.ok ? mine.data.ip : null;
    row('Seen by your server', serverIp ?? (mine.offline ? 'offline' : `unavailable (HTTP ${mine.status})`));
    if (cf) {
      row('Seen by Cloudflare', `${cf.ip}${cf.loc ? ' · country ' + cf.loc : ''}`);
      if (cf.warp) row('Cloudflare WARP', cf.warp === 'on' ? 'on' : 'off');
      if (serverIp) row('Match?', serverIp === cf.ip ? 'Same address' : 'Different — normal if one is IPv4 and the other IPv6, or if only some traffic uses a VPN/proxy');
    } else row('Seen by Cloudflare', 'could not reach (offline, or blocked by your network)');
    row('Tip', 'Turn your VPN on and run this again: the address and country should change.');
  });
  return { paint: () => { Object.assign(state, loadState()); paint(); } };
}

async function cloudflareTrace() {
  try {
    const r = await fetch('https://www.cloudflare.com/cdn-cgi/trace', { credentials: 'omit', cache: 'no-store', referrerPolicy: 'no-referrer' });
    if (!r.ok) return null;
    const kv = Object.fromEntries((await r.text()).trim().split('\n').map((l) => l.split('=')));
    return kv.ip ? kv : null;
  } catch { return null; }
}
