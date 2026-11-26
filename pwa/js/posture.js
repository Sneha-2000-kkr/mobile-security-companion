// Device-posture checklist: data, scoring and recommendations. State lives only on this device.
const KEY = 'msc_hygiene';

// [id, label, why it matters, weight 1-3]
export const GROUPS = [
  { id: 'device', title: 'Device', icon: 'fingerprint', items: [
    ['os', 'Automatic OS and app updates are on', 'Most real-world attacks use bugs that already have a fix.', 3],
    ['lock', '6-digit PIN (or stronger) plus biometrics', 'A 4-digit PIN falls in minutes if the phone is stolen.', 3],
    ['store', 'Apps only from Play Store / App Store — no sideloaded .apk files', 'SMS "install this app" links are a top banking-fraud route.', 3],
    ['find', 'Find My Device / Find My is enabled', 'Lets you locate, lock or erase a lost phone.', 2],
    ['backup', 'Encrypted backup is turned on', 'Your recovery plan if the phone is lost or ransomed.', 2],
    ['sim', 'SIM PIN set; carrier SIM-swap / port-out protection requested', 'Stops attackers hijacking your number for OTPs.', 2],
    ['protect', 'Google Play Protect is on (Android)', 'Settings → Security → Play Protect.', 1],
    ['perms', 'Reviewed permissions: camera, mic, location, SMS, accessibility', 'Remove anything an app doesn\'t clearly need.', 1],
  ] },
  { id: 'accounts', title: 'Accounts', icon: 'key', items: [
    ['mfa', 'Two-step login uses an authenticator app or passkey, not SMS', 'SMS codes can be intercepted or SIM-swapped.', 3],
    ['pm', 'A password manager generates unique passwords', 'One leaked password should never open a second account.', 2],
    ['recovery', 'Recovery email/phone are current and also protected', 'Attackers go for the weakest recovery path.', 2],
    ['sessions', 'Checked "devices signed in" for email and bank accounts', 'Sign out anything you don\'t recognise.', 1],
  ] },
  { id: 'network', title: 'Wi-Fi & network', icon: 'wifi', items: [
    ['wpa', 'Home Wi-Fi uses WPA2/WPA3 with a long passphrase', 'Never WEP or an open network.', 2],
    ['router', 'Router admin password changed, firmware updated, WPS off', 'Default router logins are public knowledge.', 2],
    ['public', 'On public Wi-Fi: no banking without VPN/mobile data; auto-join off', 'Evil-twin hotspots copy café network names.', 2],
    ['dns', 'Encrypted DNS on (Android: Private DNS; iOS: DoH profile)', 'Stops your network operator tampering with lookups.', 1],
    ['guest', 'Guest / smart-home devices on a separate network', 'A hacked smart bulb shouldn\'t see your phone.', 1],
    ['forget', 'Forgot old/unused Wi-Fi networks on the phone', 'Phones announce saved network names.', 1],
  ] },
];

export function loadState() { try { return JSON.parse(localStorage.getItem(KEY) || '{}'); } catch { return {}; } }
export function saveState(st) { try { localStorage.setItem(KEY, JSON.stringify(st)); } catch { /* private mode */ } }

export function score(state = loadState()) {
  let got = 0, max = 0, done = 0, total = 0;
  const byGroup = GROUPS.map((g) => {
    let gg = 0, gm = 0, gd = 0;
    for (const [id, , , w] of g.items) { gm += w; if (state[id]) { gg += w; gd++; } }
    got += gg; max += gm; done += gd; total += g.items.length;
    return { id: g.id, title: g.title, done: gd, total: g.items.length, pct: Math.round((gg / gm) * 100) };
  });
  return { pct: Math.round((got / max) * 100), done, total, byGroup };
}

export function rating(pct) {
  if (pct < 40) return { label: 'At risk', tone: 'bad' };
  if (pct < 70) return { label: 'Fair', tone: 'warn' };
  if (pct < 90) return { label: 'Good', tone: 'ok' };
  return { label: 'Excellent', tone: 'ok' };
}

export function recommendations(state = loadState(), n = 3) {
  return GROUPS.flatMap((g) => g.items.filter(([id]) => !state[id]).map(([id, label, why, w]) => ({ id, label, why, w, group: g.id })))
    .sort((a, b) => b.w - a.w).slice(0, n);
}
