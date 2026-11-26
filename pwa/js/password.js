import { h, icon, clear, $ } from './dom.js';

// Password strength (local) + breach check (k-anonymity). PRIVACY RULES for this file:
//  1. The password is never sent anywhere, never stored, never logged.
//  2. Only the first 5 hex chars of its SHA-1 go out, directly browser -> HIBP (not via our server).
//  3. The service worker ignores cross-origin requests, so nothing here is cached either.

const COMMON = new Set(('password 123456 12345678 123456789 1234567890 qwerty qwerty123 abc123 111111 000000 123123 654321 ' +
  'iloveyou admin welcome login letmein monkey dragon football baseball master sunshine princess shadow superman ' +
  'trustno1 passw0rd password1 password123 qwertyuiop 1q2w3e4r 1qaz2wsx zaq12wsx asdfghjkl zxcvbnm azerty ' +
  'changeme default guest root test hello freedom whatever starwars charlie donald secret computer internet ' +
  'india123 pass@123 admin123 abcd1234 iloveyou1 flower hottie loveme lovely samsung google facebook').split(' '));

// Small built-in word list (~379 common English words) for the passphrase model: NOT a full dictionary.
const WORDS = new Set((
  'able about above actor adult after again agent agree ahead alarm album alert alive allow alone along alpha amber angel anger angle animal apple april arena argue armor arrow aside atlas audio autumn avoid awake award bacon badge baker ball bamboo banana band bank barn basic basket battery beach bean bear beauty bee beef bell belt bench berry bike bird black blade blank blast blue board boat body bone book boot border bottle bowl brain branch brave bread brick bridge bright broom brown brush bubble bucket cabin cable cactus cake camel camera candle candy canoe canvas captain carbon card cargo carpet carrot castle cat cave cedar chain chair chalk charm cheese cherry chess chicken child choice circle city clap clay clean clever cliff clock cloud clown coast cobra coffee coin cold color comet copper coral correct cotton couch cow crab cream crown crystal cup curve daisy dance dawn day delta desert desk diamond dinner dolphin donkey door dragon dream dress drift drum duck eagle earth east echo egg eight elbow elephant ember engine fabric falcon family farm feather fence ferry field finger fire fish flag flame flash floor flower fog forest fox frame friend frog fruit galaxy garden garlic gate ghost giant ginger glass globe glove goat gold grape grass green grid guitar hammer hand harbor hawk heart hello hero hill honey horse hotel house ice igloo island ivory jacket jaguar jelly jewel jungle kettle key king kitchen kite kiwi knife ladder lake lamp lantern laser leaf lemon lens lily lion lizard lock lotus magic mango maple marble market meadow melon metal mint mirror monkey moon morning mountain mouse music navy needle nest night noble north novel ocean olive onion orange orbit otter oven owl paint palace panda paper parrot pearl pencil penguin pepper piano pillow pilot pine pirate planet plate pocket pond potato pretty puzzle queen rabbit radio rain rainbow raven river robot rocket rose round sail salad salmon sand school scooter seven shadow sheep shell shield ship silver sky smile snake snow soccer spider spoon spring square squirrel staple star stone storm stream sugar summer sun sunshine swan table tiger tomato tower train tree truck tulip tunnel turtle umbrella valley velvet village violin volcano walnut water whale wheel willow wind window winter wolf wonder yellow zebra zero').split(' '));

const WALKS = ['qwerty', 'asdfgh', 'zxcvbn', 'qazwsx', '1q2w3e', 'poiuyt', 'lkjhgf'];
const LEET = { '0': 'o', '1': 'l', '3': 'e', '4': 'a', '5': 's', '7': 't', '@': 'a', '$': 's', '!': 'i' };

const deLeet = (s) => [...s.toLowerCase()].map((c) => LEET[c] ?? c).join('');

function sequentialPenalty(s) {
  let n = 0, run = 1;
  for (let i = 1; i <= s.length; i++) {
    if (i < s.length && Math.abs(s.charCodeAt(i) - s.charCodeAt(i - 1)) === 1) { run++; continue; }
    if (run >= 4) n += run - 2;
    run = 1;
  }
  return n;
}

export function formatCrackTime(seconds) {
  if (seconds < 1) return 'instantly';
  const units = [['year', 31557600], ['day', 86400], ['hour', 3600], ['minute', 60], ['second', 1]];
  if (seconds >= 31557600 * 1e6) return 'longer than the age of civilisation';
  for (const [name, size] of units) {
    if (seconds >= size) {
      const v = Math.floor(seconds / size);
      return `about ${v.toLocaleString('en-US')} ${name}${v === 1 ? '' : 's'}`;
    }
  }
  return 'instantly';
}

// Passphrase model: if the text is built only from common words (plus separators, a few digits, light leetspeak),
// an attacker guesses WORDS, not letters. Charge ~11 bits per word (a 2,048-word list) instead of a full alphabet.
const LEET_OPTS = { '0': ['o'], '1': ['i', 'l'], '!': ['i', 'l'], '3': ['e'], '4': ['a'], '5': ['s'], '7': ['t'], '@': ['a'], '$': ['s'] };

function isWord(sub) {
  let cands = [''];
  for (const ch of sub.toLowerCase()) {
    const opts = /[a-z]/.test(ch) ? [ch] : LEET_OPTS[ch];
    if (!opts) return false;
    cands = cands.flatMap((c) => opts.map((o) => c + o));
    if (cands.length > 64) return false;
  }
  return cands.some((c) => WORDS.has(c));
}

function segmentWords(body) {            // fewest dictionary words that exactly cover `body`, or null
  const best = Array(body.length + 1).fill(Infinity);
  best[0] = 0;
  for (let i = 0; i < body.length; i++) {
    if (best[i] === Infinity) continue;
    for (let j = i + 3; j <= Math.min(body.length, i + 10); j++) {
      if (isWord(body.slice(i, j))) best[j] = Math.min(best[j], best[i] + 1);
    }
  }
  return best[body.length] === Infinity ? null : best[body.length];
}

export function wordModelBits(pw) {      // null when the text is not (just) dictionary words
  const chunks = pw.split(/[\s\-_.,;:+]+/).filter(Boolean);
  if (!chunks.length) return null;
  let words = 0, caps = false, extra = (chunks.length - 1) * 2;
  for (const chunk of chunks) {
    const m = chunk.match(/^(.*?)([0-9!@#$%^&*?]{0,4})$/);
    const body = m[1].length >= 3 ? m[1] : chunk, tail = body === chunk ? '' : m[2];
    const n = segmentWords(body);
    if (n === null) return null;
    words += n;
    extra += tail.length * 3.5 + [...body].filter((c) => !/[a-zA-Z]/.test(c)).length;
    if (/[A-Z]/.test(body)) caps = true;
  }
  return words ? words * 11 + extra + (caps ? 2 : 0) : null;   // capitalising words is ONE predictable pattern
}

// Rough, explainable estimate (NOT zxcvbn): charset size x effective length, with penalties,
// capped by a small passphrase/word model.
export function estimate(pw) {
  if (!pw) return { bits: 0, level: 0, label: '', notes: [], crack: '', common: false, patterns: false };
  const chars = [...pw];
  let pool = 0;
  if (/[a-z]/.test(pw)) pool += 26;
  if (/[A-Z]/.test(pw)) pool += 26;
  if (/[0-9]/.test(pw)) pool += 10;
  if (/[ -/:-@[-`{-~]/.test(pw)) pool += 33;
  if (/[^\x00-\x7F]/.test(pw)) pool += 100;
  let eff = chars.length;
  eff = Math.min(eff, [...pw.replace(/(.)\1{2,}/g, '$1$1')].length);   // aaaa -> aa
  eff -= sequentialPenalty(pw.toLowerCase());                           // 1234, abcd
  if (WALKS.some((w) => pw.toLowerCase().includes(w))) eff -= 4;        // keyboard walks
  eff = Math.max(eff, 1);
  let bits = eff * Math.log2(Math.max(pool, 2));
  const notes = [];
  const norm = deLeet(pw);
  const base = norm.replace(/[^a-z]+$/, '');                            // strip trailing digits/symbols
  if (COMMON.has(pw.toLowerCase()) || COMMON.has(norm)) {
    bits = Math.min(bits, 10); notes.push('This is one of the most common passwords — attackers try it first.');
  } else if (base.length >= 5 && COMMON.has(base) && norm.length - base.length <= 4) {
    bits = Math.min(bits, 20); notes.push('A common word plus a few digits/symbols is guessed very quickly.');
  }
  const wb = COMMON.has(pw.toLowerCase()) ? null : wordModelBits(pw);
  if (wb !== null && wb < bits) {
    bits = wb;
    notes.push('Made of common dictionary words — attackers guess word combinations. Add more unrelated random words, or use a password manager.');
  }
  if (chars.length < 12) notes.push('Short: aim for 12+ characters (or 4+ random words).');
  if (pool && pool <= 36 && chars.length < 16) notes.push('Mix in more character types, or make it much longer.');
  if (eff < chars.length - 2) notes.push('Repeats / sequences (aaa, 1234, qwerty) count for much less.');
  bits = Math.max(0, Math.round(bits));
  const common = notes.some((n) => n.startsWith('This is one of') || n.startsWith('A common word'));
  const patterns = eff < chars.length - 2;
  const level = bits < 28 ? 0 : bits < 36 ? 1 : bits < 60 ? 2 : bits < 80 ? 3 : 4;
  const label = ['Very weak', 'Weak', 'Fair', 'Good', 'Strong'][level];
  const crack = formatCrackTime(Math.pow(2, bits) / 2 / 1e10);          // 10 billion guesses/s (fast hash, GPU rig)
  return { bits, level, label, notes, crack, common, patterns };
}

export async function sha1Hex(text) {
  if (!globalThis.crypto?.subtle) throw new Error('Secure context required (use https:// or localhost).');
  const buf = await crypto.subtle.digest('SHA-1', new TextEncoder().encode(text));
  return [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('').toUpperCase();
}

const RANGE_URL = 'https://api.pwnedpasswords.com/range/';

export function criteria(pw, e = estimate(pw)) {
  return [
    ['12+ characters', [...pw].length >= 12],
    ['Upper and lower case', /[a-z]/.test(pw) && /[A-Z]/.test(pw)],
    ['Contains a number', /\d/.test(pw)],
    ['Contains a symbol', /[^A-Za-z0-9]/.test(pw)],
    ['Not a common password', !e.common],
    ['No obvious repeats or sequences', !e.patterns],
  ].map(([label, ok]) => ({ label, ok }));
}

// Returns how many times the password appears in known breaches (0 = not found).
export async function hibpCheck(password, fetchFn = (...a) => fetch(...a)) {
  return (await hibpLookup(password, fetchFn)).count;
}

// Same, but also returns the 5-char prefix that was sent (shown to the user for transparency).
export async function hibpLookup(password, fetchFn = (...a) => fetch(...a)) {
  const hash = await sha1Hex(password);
  const prefix = hash.slice(0, 5), suffix = hash.slice(5);   // ONLY `prefix` leaves the device
  const opts = { referrerPolicy: 'no-referrer', credentials: 'omit', cache: 'no-store' };
  let res;
  try {
    // Add-Padding makes every response a similar size so a network observer can't guess the bucket.
    res = await fetchFn(RANGE_URL + prefix, { ...opts, headers: { 'Add-Padding': 'true' } });
  } catch {
    res = await fetchFn(RANGE_URL + prefix, opts);           // if the CORS preflight for the header fails
  }
  if (!res.ok) throw new Error('Breach service returned HTTP ' + res.status);
  for (const line of (await res.text()).split('\n')) {
    const [s, c] = line.trim().split(':');
    if (s === suffix) return { count: Math.max(0, parseInt(c, 10) || 0), prefix };   // padded decoys have count 0
  }
  return { count: 0, prefix };
}

export function initPassword() {
  const input = $('#pw-input'), toggle = $('#pw-toggle'), card = $('#pw-strength-card'), segs = $('#pw-segs');
  const label = $('#pw-label'), stats = $('#pw-stats'), crit = $('#pw-criteria'), notes = $('#pw-notes');
  const leak = $('#pw-leak'), btn = $('#pw-check'), diagram = $('#pw-privacy');
  const tones = ['bad', 'bad', 'warn', 'ok', 'ok'];
  const statRow = (k, v) => h('div', {}, h('dt', { text: k }), h('dd', { text: v }));
  const resetDiagram = () => { clear(diagram); diagram.append(h('span', { class: 'pill-sent' }, 'sent', h('b', { text: '•••••' })), h('span', { class: 'pill-kept' }, 'stays on phone', h('b', { text: '•'.repeat(35) }))); };

  input.addEventListener('input', () => {
    const pw = input.value, e = estimate(pw);
    btn.disabled = !pw; clear(leak); resetDiagram();
    card.hidden = !pw;
    if (!pw) return;
    segs.dataset.level = String(e.level);
    label.className = `chip t-${tones[e.level]}`; label.textContent = e.label;
    clear(stats); stats.append(statRow('Entropy (est.)', `~${e.bits} bits`), statRow('Offline cracking', e.crack));
    clear(crit); for (const c of criteria(pw, e)) crit.append(h('li', { class: c.ok ? 'ok' : 'no' }, icon(c.ok ? 'check-circle' : 'x-circle'), c.label));
    clear(notes); for (const n of e.notes) notes.append(h('li', {}, icon('info'), n));
  });

  toggle.addEventListener('click', () => {
    const show = input.type === 'password';
    input.type = show ? 'text' : 'password';
    toggle.setAttribute('aria-pressed', String(show));
    toggle.setAttribute('aria-label', show ? 'Hide password' : 'Show password');
  });

  btn.addEventListener('click', async () => {
    btn.disabled = true;
    const line = (tone, ic, text) => { clear(leak); leak.className = `result-line tone-${tone}`; leak.append(icon(ic), h('div', { text })); };
    line('mute', 'clock', 'Checking…');
    try {
      const { count, prefix } = await hibpLookup(input.value);
      clear(diagram);
      diagram.append(h('span', { class: 'pill-sent' }, 'sent', h('b', { text: prefix })), h('span', { class: 'pill-kept' }, 'stayed on phone', h('b', { text: '•'.repeat(35) })));
      count > 0
        ? line('bad', 'shield-alert', `Found in breaches ${count.toLocaleString('en-US')} times. Never use this password again, anywhere.`)
        : line('ok', 'shield-check', 'Not found in known breaches. That does not prove it is strong — see the strength meter.');
    } catch (err) {
      line('mute', 'info', navigator.onLine ? `Could not run the check: ${err.message}` : 'You are offline — the breach check needs a connection.');
    } finally { btn.disabled = !input.value; }
  });
}
