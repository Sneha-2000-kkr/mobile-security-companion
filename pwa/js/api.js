// Same-origin API client. The API token lives in localStorage (this device only).
// Passwords NEVER go through this module — see password.js.
const KEY = 'msc_token';

export const getToken = () => { try { return localStorage.getItem(KEY) || ''; } catch { return ''; } };
export const setToken = (v) => { try { localStorage.setItem(KEY, v); } catch { /* private mode */ } };

// Connection state shown in the header chip: ok | offline | cached | auth | error
let conn = 'unknown';
export const getConn = () => conn;
function setConn(c) {
  if (c === conn) return;
  conn = c;
  dispatchEvent(new CustomEvent('msc:conn', { detail: c }));
}

export async function api(path, { method = 'GET', body } = {}) {
  const headers = { Accept: 'application/json' };
  const token = getToken();
  if (token) headers['X-API-Token'] = token;
  if (body !== undefined) headers['Content-Type'] = 'application/json';
  let res;
  try {
    res = await fetch(path, {
      method, headers, credentials: 'omit', cache: 'no-store',
      body: body !== undefined ? JSON.stringify(body) : undefined,
    });
  } catch {
    setConn('offline');
    return { ok: false, status: 0, offline: true, data: null, fromCache: false };
  }
  let data = null;
  try { data = await res.json(); } catch { /* non-JSON error page */ }
  const fromCache = res.headers.get('x-sw-cache') === '1';
  setConn(res.ok ? (fromCache ? 'cached' : 'ok') : (res.status === 401 || res.status === 503) ? 'auth' : 'error');
  return { ok: res.ok, status: res.status, data, fromCache };
}
