// Small reusable UI building blocks (all DOM-built, nothing is parsed as HTML).
import { h, s, icon } from './dom.js';

/** Progress/score ring. value 0..100, tone: ok|warn|bad|info. */
export function ring({ value, size = 128, stroke = 11, tone = 'info', num, cap }) {
  const r = (size - stroke) / 2, c = 2 * Math.PI * r, v = Math.max(0, Math.min(100, value));
  const svg = s('svg', { width: size, height: size, viewBox: `0 0 ${size} ${size}`, 'aria-hidden': 'true' },
    s('circle', { class: 'track', cx: size / 2, cy: size / 2, r, 'stroke-width': stroke }),
    s('circle', { class: 'bar', cx: size / 2, cy: size / 2, r, 'stroke-width': stroke,
      'stroke-dasharray': `${(c * v) / 100} ${c}`, transform: `rotate(-90 ${size / 2} ${size / 2})` }));
  return h('div', { class: `ring tone-${tone}`, role: 'img', 'aria-label': `${cap || 'Score'}: ${num ?? Math.round(v)}` }, svg,
    h('div', { class: 'ring-center' }, h('div', { class: 'ring-num', text: String(num ?? Math.round(v)) }), cap ? h('div', { class: 'ring-cap', text: cap }) : null));
}

export const chip = (text, tone = 'mute', ic) => h('span', { class: `chip t-${tone}` }, ic ? icon(ic, 'sm') : null, text);

export function tile({ label, value, sub, tone, ic }) {
  return h('div', { class: `tile ${tone ? 'tone-' + tone : ''}` },
    h('div', { class: 'tile-top' }, h('span', { text: label }), icon(ic)),
    h('div', { class: 'tile-val', text: String(value) }),
    sub ? h('div', { class: 'tile-sub', text: sub }) : null);
}

/** A tappable/static list row with an icon badge. */
export function row({ ic, tone = 'info', title, sub, right, onClick }) {
  const inner = [
    h('span', { class: `row-ic ${tone === 'info' ? '' : 't-' + tone}` }, icon(ic)),
    h('span', { class: 'row-main' }, h('div', { class: 'row-title', text: title }), sub ? h('div', { class: 'row-sub', text: sub }) : null),
    right || null,
    onClick ? icon('chevron', 'chev') : null,
  ];
  if (onClick) { const b = h('button', { type: 'button', class: 'row' }, inner); b.addEventListener('click', onClick); return h('li', {}, b); }
  return h('li', { class: 'row' }, inner);
}

export const emptyState = (ic, title, sub) =>
  h('div', { class: 'empty' }, icon(ic), h('b', { text: title }), sub ? h('span', { text: sub }) : null);

export function ago(ts, now = Date.now() / 1000) {
  const sec = Math.max(0, Math.round(now - ts));
  if (sec < 60) return 'just now';
  if (sec < 3600) return `${Math.floor(sec / 60)} min ago`;
  if (sec < 86400) return `${Math.floor(sec / 3600)} h ago`;
  return `${Math.floor(sec / 86400)} d ago`;
}

export const defang = (u) => String(u).replace(/http/gi, 'hxxp').replace(/\./g, '[.]');
export const hostOf = (u) => { try { return new URL(u).hostname || u; } catch { return String(u).slice(0, 60); } };
