import { api } from './api.js';
import { h, s, icon, clear, $ } from './dom.js';
import { ring, chip, tile, row, emptyState, ago, defang } from './ui.js';
import { GROUPS, loadState, score, rating, recommendations } from './posture.js';
import { getHistory } from './history.js';
import { getSeen, sevInfo } from './alerts.js';

const TONE = { 'Safe': 'ok', 'Suspicious': 'warn', 'High-Risk Phishing': 'bad' };
const V_ICON = { ok: 'shield-check', warn: 'warn', bad: 'shield-alert' };

function activityChart(days) {
  const W = 300, H = 112, base = 92, top = 8, bw = 30, gap = 10, left = (W - (7 * bw + 6 * gap)) / 2;
  const max = Math.max(1, ...days.map((d) => d.safe + d.suspicious + d.high));
  const total = days.reduce((n, d) => n + d.safe + d.suspicious + d.high, 0);
  const svg = s('svg', { class: 'chart', viewBox: `0 0 ${W} ${H}`, role: 'img', 'aria-label': 'Links checked per day for the last 7 days' },
    s('line', { class: 'base', x1: 6, x2: W - 6, y1: base + .5, y2: base + .5 }));
  days.forEach((d, i) => {
    const x = left + i * (bw + gap);
    let y = base;
    for (const [key, cls] of [['safe', 'bar-safe'], ['suspicious', 'bar-sus'], ['high', 'bar-high']]) {
      const hh = (d[key] / max) * (base - top);
      if (hh > 0) { y -= hh; svg.append(s('rect', { class: cls, x, y, width: bw, height: hh, rx: 3 })); }
    }
    const lbl = new Date(`${d.day}T00:00:00Z`).toLocaleDateString('en-US', { weekday: 'short', timeZone: 'UTC' });
    const t = s('text', { class: 'axis', x: x + bw / 2, y: H - 6, 'text-anchor': 'middle' }); t.textContent = lbl.slice(0, 3);
    svg.append(t);
  });
  if (!total) { const t = s('text', { class: 'axis', x: W / 2, y: 50, 'text-anchor': 'middle' }); t.textContent = 'No links checked yet this week'; svg.append(t); }
  return svg;
}

export function initOverview({ go, openSettings }) {
  const root = $('#home-body');
  let last = { data: null, ov: null };

  function status(data, ov) {
    const sc = score(), rt = rating(sc.pct);
    if (!data) {
      const msg = ov === null ? ['Checking protection…', 'Contacting your server.'] : ov?.status === 401 || ov?.status === 503 ? ['Server not connected', 'Add your API token in Settings to see live protection data.']
        : ov?.offline ? ['You\'re offline', 'Showing on-device data only. Live protection data returns when you reconnect.']
        : ['Can\'t reach the server', 'Showing on-device data only.'];
      return { tone: 'mute', title: msg[0], sub: msg[1], needsServer: true, sc, rt };
    }
    const seen = getSeen();
    const unseen = (data.recent_alerts || []).filter((a) => a.id > seen && ['high', 'critical'].includes(a.severity)).length;
    if (unseen) return { tone: 'bad', title: 'Action needed', sub: `${unseen} unreviewed high-severity alert${unseen > 1 ? 's' : ''} from your agents.`, sc, rt, cta: ['alerts', 'Review alerts'] };
    if (sc.pct < 40) return { tone: 'warn', title: 'Needs attention', sub: 'Your device setup has gaps. Fixing the top items takes a few minutes.', sc, rt, cta: ['health', 'Improve posture'] };
    return { tone: 'ok', title: 'No active threats', sub: 'Link shield and password vault are ready. No unreviewed high-severity alerts.', sc, rt };
  }

  function render(data, ov) {
    last = { data, ov };
    clear(root);
    const st = status(data, ov);
    root.append(h('div', { class: 'screen' }));
    const scr = root.firstChild;

    // hero
    const heroText = h('div', {}, h('h2', { text: st.title }), h('p', { class: 'hero-sub', text: st.sub }));
    const chips = h('div', { class: 'chips' }, chip(`Posture: ${st.rt.label}`, st.rt.tone, 'activity'),
      data ? chip('Server connected', 'ok', 'server') : chip('Server offline', 'mute', 'server'));
    heroText.append(chips);
    if (st.needsServer) { const b = h('button', { type: 'button', class: 'btn primary', text: 'Open settings' }); b.addEventListener('click', openSettings); heroText.append(h('div', { class: 'btn-row' }, b)); }
    if (st.cta) { const b = h('button', { type: 'button', class: 'btn primary', text: st.cta[1] }); b.addEventListener('click', () => go(st.cta[0])); heroText.append(h('div', { class: 'btn-row' }, b)); }
    scr.append(h('div', { class: `hero tone-${st.tone}` }, ring({ value: st.sc.pct, size: 132, stroke: 12, tone: st.rt.tone, num: String(st.sc.pct), cap: 'posture' }), heroText));

    // tiles
    const t = data?.scans.totals, a = data?.alerts;
    const v = (x) => (data ? x : '—');
    scr.append(h('div', { class: 'tiles' },
      tile({ label: 'Links checked', value: v(t?.total), sub: 'last 7 days', ic: 'link' }),
      tile({ label: 'Threats caught', value: v(t?.high), sub: 'high-risk verdicts', tone: data ? (t.high ? 'bad' : 'ok') : '', ic: 'shield-alert' }),
      tile({ label: 'Suspicious', value: v(t?.suspicious), sub: 'flagged for caution', tone: data && t.suspicious ? 'warn' : '', ic: 'warn' }),
      tile({ label: 'Open alerts', value: v(a ? a.high + a.critical : undefined), sub: data ? `${a.total} total this week` : 'high & critical', tone: data && a.high + a.critical ? 'bad' : '', ic: 'bell' })));

    // chart + modules
    const chart = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('activity'), 'Threat activity'), chip('7 days', 'mute')),
      data ? activityChart(data.scans.days) : emptyState('activity', 'No data yet', 'Connect your server to see activity.'),
      h('div', { class: 'legend' }, h('span', { class: 'l-safe' }, h('i'), 'Safe'), h('span', { class: 'l-sus' }, h('i'), 'Suspicious'), h('span', { class: 'l-high' }, h('i'), 'High-risk')));
    const ig = data?.integrations;
    const engines = ['Heuristics', ig?.tls_probe ? 'TLS' : null, ig?.virustotal ? 'VirusTotal' : null, ig?.safe_browsing ? 'Safe Browsing' : null].filter(Boolean);
    const modules = h('div', { class: 'card' },
      h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('shield-check'), 'Protection')),
      h('ul', { class: 'rows' },
        row({ ic: 'link', tone: 'ok', title: 'Link & QR Shield', sub: data ? engines.join(' · ') : 'Heuristics (needs server)', right: chip('Active', data ? 'ok' : 'mute'), onClick: () => go('scan') }),
        row({ ic: 'send', tone: ig?.telegram ? 'ok' : 'mute', title: 'Message Shield (Telegram)', sub: ig?.telegram ? `Bot configured · ${ig.telegram_chats} allowed chat${ig.telegram_chats === 1 ? '' : 's'}` : data ? 'Not configured — forward messages once the bot is set up' : 'Status unavailable', right: chip(ig?.telegram ? 'Active' : 'Off', ig?.telegram ? 'ok' : 'mute'), onClick: () => go('scan') }),
        row({ ic: 'key', tone: 'ok', title: 'Password Vault', sub: 'On-device strength · k-anonymity breach check', right: chip('Active', 'ok'), onClick: () => go('password') }),
        row({ ic: 'globe', tone: 'info', title: 'Network check', sub: 'Public IP / VPN comparison', right: chip('Run', 'info'), onClick: () => go('health') }),
        row({ ic: 'fingerprint', tone: st.rt.tone, title: 'Device posture', sub: `${st.sc.done} of ${st.sc.total} protections in place`, right: chip(st.rt.label, st.rt.tone), onClick: () => go('health') })));
    scr.append(h('div', { class: 'grid-2' }, chart, modules));

    // recommendations
    const recs = recommendations(loadState(), 3);
    if (recs.length) {
      scr.append(h('div', { class: 'card' },
        h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('shield-alert'), 'Recommended actions'), chip('Highest impact first', 'mute')),
        h('ul', { class: 'rows' }, recs.map((r) => row({ ic: 'warn', tone: r.w >= 3 ? 'bad' : 'warn', title: r.label, sub: r.why, onClick: () => go('health') })))));
    }

    // alerts + recent checks
    const al = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('bell'), 'Latest alerts')),
      data?.recent_alerts?.length
        ? h('ul', { class: 'rows' }, data.recent_alerts.slice(0, 3).map((x) => { const si = sevInfo(x.severity); return row({ ic: si.ic, tone: si.tone, title: x.title, sub: `${x.source} · ${ago(x.ts)}`, onClick: () => go('alerts') }); }))
        : emptyState('shield-check', data ? 'No alerts' : 'Not connected', data ? 'Your agents have not reported anything.' : ''));
    const hist = getHistory().slice(0, 3);
    const rc = h('div', { class: 'card' }, h('div', { class: 'card-head' }, h('h2', { class: 'card-title' }, icon('clock'), 'Recent checks')),
      hist.length
        ? h('ul', { class: 'rows' }, hist.map((e) => { const tn = TONE[e.verdict] || 'warn'; return row({ ic: V_ICON[tn], tone: tn, title: e.verdict, sub: `${e.host} · ${ago(e.t)}`, onClick: () => go('scan') }); }))
        : emptyState('link', 'No checks yet', 'Paste a link on the Scan tab.'));
    scr.append(h('div', { class: 'grid-2' }, al, rc));
  }

  async function load() {
    const ov = await api('/api/overview');
    render(ov.ok ? ov.data : null, ov);
  }
  render(null, null);
  return { load, rerender: () => render(last.data, last.ov) };
}
