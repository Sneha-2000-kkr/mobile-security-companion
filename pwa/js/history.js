// On-device "recent checks": verdict + defanged domain only. Never the message text or full URL.
const KEY = 'msc_history';
const MAX = 20;
export function getHistory() { try { return JSON.parse(localStorage.getItem(KEY) || '[]'); } catch { return []; } }
export function addHistory(entry) {
  const list = [{ ...entry, t: Date.now() / 1000 }, ...getHistory()].slice(0, MAX);
  try { localStorage.setItem(KEY, JSON.stringify(list)); } catch { /* ignore */ }
}
export function clearHistory() { try { localStorage.removeItem(KEY); } catch { /* ignore */ } }
