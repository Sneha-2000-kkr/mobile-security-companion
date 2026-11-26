/* Service worker — offline app shell.
 *
 * What is cached:      the app's own static files, and the last GET /api/alerts and /api/overview responses.
 * What is NEVER cached: POST /api/scan, /api/whoami, anything cross-origin (e.g. the HIBP password
 *                       range request is not touched by this worker at all).
 * Bump VERSION when you ship a change to the file list.
 */
const VERSION = 'v2';
const SHELL = `msc-shell-${VERSION}`;
const DATA = 'msc-data-v1';
const ASSETS = [
  '/', '/index.html', '/app.css', '/manifest.json',
  '/js/app.js', '/js/dom.js', '/js/ui.js', '/js/api.js', '/js/posture.js', '/js/history.js', '/js/scan.js', '/js/password.js',
  '/js/health.js', '/js/alerts.js', '/js/overview.js',
  '/icons/icon-192.png', '/icons/icon-512.png', '/icons/icon-maskable-512.png', '/icons/apple-touch-icon.png',
];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(SHELL).then((c) => c.addAll(ASSETS)));
});

self.addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const k of await caches.keys()) if (k !== SHELL && k !== DATA) await caches.delete(k);
    await self.clients.claim();
  })());
});

self.addEventListener('message', (event) => { if (event.data === 'SKIP_WAITING') self.skipWaiting(); });

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;               // never touch third parties
  if (url.pathname === '/api/alerts' || url.pathname === '/api/overview') return event.respondWith(dataNetworkFirst(req));
  if (url.pathname.startsWith('/api/')) return;                   // network only
  if (req.mode === 'navigate') return event.respondWith(navigate(req, url));
  event.respondWith(staleWhileRevalidate(req));
});

async function navigate(req, url) {
  const cache = await caches.open(SHELL);
  try {
    const ctrl = new AbortController();
    const t = setTimeout(() => ctrl.abort(), 3000);               // slow network == treat as offline
    const res = await fetch(req, { signal: ctrl.signal });
    clearTimeout(t);
    if (res.ok && (url.pathname === '/' || url.pathname === '/index.html')) cache.put('/index.html', res.clone());
    return res;
  } catch {
    return (await cache.match('/index.html')) || Response.error();
  }
}

async function staleWhileRevalidate(req) {
  const cache = await caches.open(SHELL);
  const cached = await cache.match(req);
  const refresh = fetch(req).then((res) => { if (res.ok) cache.put(req, res.clone()); return res; }).catch(() => undefined);
  return cached || (await refresh) || Response.error();
}

async function dataNetworkFirst(req) {
  const cache = await caches.open(DATA);
  try {
    const res = await fetch(req);
    if (res.ok) cache.put(req.url, res.clone());
    return res;
  } catch {
    const cached = await cache.match(req.url);
    if (!cached) return new Response('{"error":"offline"}', { status: 503, headers: { 'Content-Type': 'application/json' } });
    const headers = new Headers(cached.headers);
    headers.set('x-sw-cache', '1');                               // lets the UI say "offline copy"
    return new Response(cached.body, { status: 200, headers });
  }
}
