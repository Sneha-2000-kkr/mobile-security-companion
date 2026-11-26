import { api } from './api.js';
import { h, icon, clear, $ } from './dom.js';
import { ring, chip, ago, defang, hostOf, row, emptyState } from './ui.js';
import { addHistory, getHistory, clearHistory } from './history.js';

export { defang };
const TONE = { 'Safe': 'ok', 'Suspicious': 'warn', 'High-Risk Phishing': 'bad' };
const V_ICON = { ok: 'shield-check', warn: 'warn', bad: 'shield-alert' };
const HEADLINE = { ok: 'No red flags found', warn: 'Treat with caution', bad: 'Do not open this' };
const ACTION = {
  ok: 'No red flags found — but this is not a guarantee. If it asks for money, an OTP or a password, stop.',
  warn: 'Don\'t open it for now. If it claims to be your bank or a courier, open their official app yourself.',
  bad: 'Do NOT open it. Never enter passwords, card details or OTPs. Delete the message and report it (India: 1930 / cybercrime.gov.in).',
};

function engineChips(links) {
  const intel = links.map((l) => l.intel || {});
  const first = (k) => intel.map((i) => i[k]).find(Boolean);
  const chips = [chip('Heuristics', 'ok', 'check')];
  const tls = first('tls');
  chips.push(!tls ? chip('TLS not checked', 'mute') : tls.ok === true ? chip('TLS valid', 'ok', 'lock') : tls.ok === false ? chip('TLS invalid', 'bad', 'lock') : chip('TLS unknown', 'mute'));
  const vt = first('virustotal');
  chips.push(!vt ? chip('VirusTotal off', 'mute')
    : vt.status === 'ok' ? (vt.malicious + vt.suspicious > 0 ? chip(`VirusTotal: ${vt.malicious + vt.suspicious} flagged`, 'bad') : chip('VirusTotal clean', 'ok'))
    : vt.status === 'unknown' ? chip('VirusTotal: not seen', 'mute') : chip('VirusTotal unavailable', 'mute'));
  const gsb = first('safe_browsing');
  chips.push(!gsb ? chip('Safe Browsing off', 'mute')
    : gsb.status !== 'ok' ? chip('Safe Browsing unavailable', 'mute')
    : gsb.matched ? chip('Safe Browsing: listed', 'bad') : chip('Safe Browsing clean', 'ok'));
  return h('div', { class: 'engines' }, chips);
}

function factorList(reasons) {
  const items = reasons.filter((r) => r.code !== 'unwrapped' && r.code !== 'clean');
  if (!items.length) return null;
  return h('ul', { class: 'factors' }, items.map((r) => h('li', {},
    h('div', { class: 'factor-top' }, h('span', { text: r.message }), h('span', { class: 'factor-pts', text: r.points ? `+${r.points}` : 'info' })),
    h('div', { class: `meterbar ${r.points >= 40 ? 'high' : r.points ? '' : 'info'}` }, h('i', {}))
  )));
}

function setBarWidths(root, reasons) {
  const items = reasons.filter((r) => r.code !== 'unwrapped' && r.code !== 'clean');
  root.querySelectorAll('.factors .meterbar i').forEach((el, i) => { el.style.width = `${Math.max(6, Math.min(100, (items[i].points || 4) * 2))}%`; });
}

function trail(link, tone) {
  const safe = tone === 'ok';
  const show = (u) => (safe ? u : defang(u));
  const chain = link.chain.length ? link.chain : [link.final_url];
  return h('ol', { class: 'trail' }, chain.map((u, i) => {
    const last = i === chain.length - 1;
    const cap = chain.length === 1 ? 'Destination' : i === 0 ? 'You received' : last ? 'Lands on' : 'Redirects via';
    return h('li', { class: last ? 'final' : '' }, h('span', { class: 't-cap', text: cap }),
      h('span', { class: 'mono', text: last ? show(u) : show(hostOf(u)) }));
  }));
}

export function renderResult(box, res) {
  clear(box);
  const tone = TONE[res.verdict] || 'warn';
  const card = h('div', { class: `verdict tone-${tone}` });
  card.append(h('div', { class: 'verdict-top' },
    ring({ value: res.score, size: 92, stroke: 9, tone, num: res.score, cap: 'risk' }),
    h('div', {},
      h('div', { class: 'verdict-title' }, icon(V_ICON[tone], 'lg'), res.verdict),
      h('div', { class: 'muted', text: HEADLINE[tone] }))));
  card.append(engineChips(res.links || []));

  const links = res.links || [];
  links.forEach((l, idx) => {
    const sec = h('div', { class: idx ? 'link-card' : 'link-card first' });
    sec.append(h('div', { class: 'section-label', text: links.length > 1 ? `Link ${idx + 1} — journey` : 'Link journey' }), trail(l, TONE[l.verdict] || tone));
    const f = factorList(l.reasons);
    if (f) { sec.append(h('div', { class: 'section-label', text: 'Why it was flagged' }), f); }
    else sec.append(h('p', { class: 'muted', text: 'No red flags found in this link.' }));
    card.append(sec);
    setBarWidths(sec, l.reasons);
  });
  if (res.text_reasons?.length) {
    const sec = h('div', { class: 'link-card' }, h('div', { class: 'section-label', text: 'Message wording' }), factorList(res.text_reasons));
    card.append(sec); setBarWidths(sec, res.text_reasons);
  }
  if (!links.length) card.append(h('p', { class: 'muted', text: 'No link found in this text — judged on wording only.' }));
  card.append(h('div', { class: `action tone-${tone}` }, icon(tone === 'ok' ? 'info' : 'shield-alert'), h('div', { text: ACTION[tone] })));
  const notes = [...new Set([...(res.notes || []), ...links.flatMap((l) => l.notes || [])])];
  if (notes.length) card.append(h('p', { class: 'hint', text: notes.join(' · ') }));
  box.append(card);
}

function message(box, text, tone = 'mute') {
  clear(box);
  box.append(h('div', { class: `card` }, h('div', { class: `result-line tone-${tone}` }, icon(tone === 'bad' ? 'warn' : 'info'), h('div', { text }))));
}

function renderHistory(list) {
  clear(list);
  const items = getHistory();
  if (!items.length) { list.append(h('li', {}, emptyState('clock', 'No checks yet', 'Your last 20 checks appear here.'))); return; }
  for (const e of items.slice(0, 8)) {
    const tone = TONE[e.verdict] || 'warn';
    list.append(row({ ic: V_ICON[tone], tone, title: e.verdict, sub: `${e.host} · ${ago(e.t)}`, right: chip(`${e.score}`, tone) }));
  }
}

export function initScan({ onChecked } = {}) {
  const input = $('#scan-input'), box = $('#scan-result'), hist = $('#history-list');
  renderHistory(hist);

  async function runScan(text) {
    text = (text ?? input.value).trim();
    if (!text) return;
    message(box, 'Scanning…');
    const r = await api('/api/scan', { method: 'POST', body: { text } });
    if (r.ok) {
      renderResult(box, r.data);
      const main = r.data.links?.[0];
      addHistory({ verdict: r.data.verdict, score: r.data.score, host: main ? defang(hostOf(main.final_url)) : 'text only', n: r.data.links?.length || 0 });
      renderHistory(hist); onChecked?.();
      return;
    }
    message(box,
      r.offline ? 'Can\'t reach the scanner (offline?). Treat the link as UNVERIFIED — don\'t open it.'
      : r.status === 401 ? 'The server rejected the API token. Open Settings and enter it.'
      : r.status === 503 ? 'The server has no API_TOKEN configured yet (see the setup guide).'
      : r.status === 429 ? 'Too many scans in a minute. Wait a moment and try again.'
      : `Scan failed (HTTP ${r.status}).`, 'bad');
  }

  $('#scan-btn').addEventListener('click', () => runScan());
  $('#scan-clear').addEventListener('click', () => { input.value = ''; clear(box); input.focus(); });
  $('#history-clear').addEventListener('click', () => { clearHistory(); renderHistory(hist); onChecked?.(); });
  $('#paste-btn').addEventListener('click', async () => {
    try { input.value = await navigator.clipboard.readText(); input.focus(); } catch { message(box, 'Clipboard access was blocked — long-press the box and paste.'); }
  });
  window.__msc_scan = runScan;   // used by the share-target handler in app.js

  // ---- QR
  const qrBox = $('#qr-box'), video = $('#qr-video'), qrMsg = $('#qr-msg'), unsupported = $('#qr-unsupported');
  let stream = null, timer = null, detector = null;
  const supported = 'BarcodeDetector' in window && !!navigator.mediaDevices?.getUserMedia;
  if (!supported) $('#qr-btn').addEventListener('click', () => { unsupported.hidden = false; });

  function stop() {
    clearInterval(timer); timer = null;
    stream?.getTracks().forEach((t) => t.stop()); stream = null;
    video.srcObject = null; qrBox.hidden = true;
  }
  const handleCode = (raw) => { stop(); input.value = raw; runScan(raw); };

  if (supported) {
    $('#qr-btn').addEventListener('click', async () => {
      unsupported.hidden = true;
      detector ??= new BarcodeDetector({ formats: ['qr_code'] });
      qrBox.hidden = false; qrMsg.textContent = 'Starting camera…';
      try {
        stream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: { ideal: 'environment' } }, audio: false });
        video.srcObject = stream; await video.play();
        qrMsg.textContent = 'Point at the QR code. It is only scanned — never opened.';
        timer = setInterval(async () => {
          try { const codes = await detector.detect(video); if (codes.length) handleCode(codes[0].rawValue); } catch { /* frame not ready */ }
        }, 300);
      } catch { qrMsg.textContent = 'Camera permission was denied or no camera is available.'; }
    });
    $('#qr-file').addEventListener('change', async (ev) => {
      const f = ev.target.files?.[0]; if (!f) return;
      try {
        const bmp = await createImageBitmap(f);
        const codes = await (detector ??= new BarcodeDetector({ formats: ['qr_code'] })).detect(bmp);
        if (codes.length) handleCode(codes[0].rawValue); else qrMsg.textContent = 'No QR code found in that photo.';
      } catch { qrMsg.textContent = 'Could not read that image.'; }
      ev.target.value = '';
    });
  }
  $('#qr-stop').addEventListener('click', stop);
  document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); });
  return { renderHistory: () => renderHistory(hist) };
}
